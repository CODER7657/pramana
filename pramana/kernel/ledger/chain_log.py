"""Hash-chained, append-only evidence ledger.

Every verdict the kernel produces is appended here as a linked record. The
chain is the non-repudiation artifact: it answers, after the fact, who
authorised what, within which limits, and who exceeded them.

Two design decisions worth stating explicitly.

**The chain lives in the ledger row, not on the Verdict.** A verdict's
``content_hash()`` must be a function of the decision alone, so the same
decision hashes identically whether it is record 1 or record 100,000. Putting
``prev_hash`` on the verdict would make an authorisation's identity depend on
when it happened to be logged. :class:`LedgerRecord` wraps a verdict instead.

**Storage is append-only JSONL, one record per line.** A third party in a
dispute must be able to verify the chain without running our code. JSONL plus
RFC 8785 canonicalisation means the verification algorithm is a paragraph of
prose, not a dependency.

A ledger write failure is *not* recoverable on the money path. An authorisation
we cannot evidence is an authorisation we do not grant -- see
:class:`LedgerUnavailableError` and the threat model in SECURITY.md.
"""

from __future__ import annotations

import hashlib
import json
import logging
import os
import sys
import threading
import time
from collections.abc import Iterator
from contextlib import AbstractContextManager, contextmanager, nullcontext
from dataclasses import dataclass
from datetime import UTC, datetime
from pathlib import Path
from typing import IO, Any, Final, Protocol, runtime_checkable

import rfc8785

from pramana.kernel.verdict import Verdict

if sys.platform == "win32":
    import msvcrt

    def _try_lock(fh: IO[bytes]) -> None:
        fh.seek(0)
        msvcrt.locking(fh.fileno(), msvcrt.LK_NBLCK, 1)

    def _unlock(fh: IO[bytes]) -> None:
        fh.seek(0)
        msvcrt.locking(fh.fileno(), msvcrt.LK_UNLCK, 1)

else:
    import fcntl

    def _try_lock(fh: IO[bytes]) -> None:
        fcntl.flock(fh, fcntl.LOCK_EX | fcntl.LOCK_NB)

    def _unlock(fh: IO[bytes]) -> None:
        fcntl.flock(fh, fcntl.LOCK_UN)


logger = logging.getLogger(__name__)

GENESIS_HASH: Final = "0" * 64
"""``prev_hash`` of the first record. Not a real digest -- a chain terminator."""

_HEX64 = 64
_LOCK_TIMEOUT_S = 5.0
_LOCK_RETRY_S = 0.002
_TAIL_BLOCK = 8192


class LedgerError(Exception):
    """Base class for ledger failures."""


class LedgerIntegrityError(LedgerError):
    """The chain does not verify. Something was altered, removed, or reordered."""

    def __init__(self, sequence: int, reason: str) -> None:
        self.sequence = sequence
        self.reason = reason
        super().__init__(f"record {sequence}: {reason}")


class LedgerUnavailableError(LedgerError):
    """The ledger could not be written.

    Callers on the money path must translate this into an ``INDETERMINATE``
    obligation, which rejects. An authorisation that cannot be evidenced is not
    an authorisation.
    """


@dataclass(frozen=True, slots=True)
class LedgerRecord:
    """One link in the chain: a verdict, its position, and its binding."""

    sequence: int
    verdict_hash: str
    """``Verdict.content_hash()`` -- binds this record to a specific decision."""

    prev_hash: str
    """The previous record's :meth:`record_hash`, or :data:`GENESIS_HASH`."""

    recorded_at: datetime
    mandate_ref: str
    """AP2 canonical receipt reference. The protocol-level anchor, denormalised
    onto the record so a dispute can be located without replaying the chain."""

    trace_id: str
    decision: str
    verdict: dict[str, Any]
    """The full verdict payload, so the record is self-contained evidence."""

    def __post_init__(self) -> None:
        if self.sequence < 0:
            raise ValueError("sequence must be non-negative")
        for name, value in (
            ("verdict_hash", self.verdict_hash),
            ("prev_hash", self.prev_hash),
        ):
            if len(value) != _HEX64 or not all(c in "0123456789abcdef" for c in value):
                raise ValueError(f"{name} must be a 64-char lowercase hex digest")
        if self.recorded_at.tzinfo is None:
            raise ValueError("recorded_at must be timezone-aware")

    def linking_payload(self) -> dict[str, Any]:
        """Exactly the fields the record hash commits to.

        The verdict body is committed *by reference* through ``verdict_hash``,
        which is itself a JCS digest of the verdict. Hashing the body again
        here would be redundant and would couple the chain to verdict
        serialisation details.
        """
        return {
            "sequence": self.sequence,
            "verdict_hash": self.verdict_hash,
            "prev_hash": self.prev_hash,
            "recorded_at": self.recorded_at.astimezone(UTC).isoformat(),
            "mandate_ref": self.mandate_ref,
            "trace_id": self.trace_id,
            "decision": self.decision,
        }

    def record_hash(self) -> str:
        return hashlib.sha256(rfc8785.dumps(self.linking_payload())).hexdigest()

    def to_dict(self) -> dict[str, Any]:
        payload = self.linking_payload()
        payload["record_hash"] = self.record_hash()
        payload["verdict"] = self.verdict
        return payload

    @classmethod
    def from_dict(cls, raw: dict[str, Any]) -> LedgerRecord:
        return cls(
            sequence=int(raw["sequence"]),
            verdict_hash=raw["verdict_hash"],
            prev_hash=raw["prev_hash"],
            recorded_at=datetime.fromisoformat(raw["recorded_at"]),
            mandate_ref=raw["mandate_ref"],
            trace_id=raw["trace_id"],
            decision=raw["decision"],
            verdict=raw.get("verdict", {}),
        )


@runtime_checkable
class LedgerStore(Protocol):
    """Storage backend. Swappable without touching chain logic."""

    def append(self, record: LedgerRecord) -> None: ...
    def read_all(self) -> Iterator[LedgerRecord]: ...
    def last(self) -> LedgerRecord | None: ...
    def count(self) -> int: ...


class JsonlStore:
    """Append-only JSONL. One record per line, newest last.

    Safe for several threads and several processes on one machine: each append
    holds a lock on ``<ledger>.lock``. Not safe on a network filesystem that does
    not honour file locks.
    """

    def __init__(
        self, path: Path | str, *, lock_timeout_s: float = _LOCK_TIMEOUT_S
    ) -> None:
        self.path = Path(path)
        self._lock_timeout_s = lock_timeout_s

    @contextmanager
    def exclusive(self) -> Iterator[None]:
        """Hold the ledger across read-last-then-append, and repair a torn tail.

        Raises :class:`LedgerUnavailableError` rather than waiting for ever, so a
        stuck writer becomes a rejection and not a hung checkout.
        """
        lock_path = self.path.with_name(self.path.name + ".lock")
        try:
            self.path.parent.mkdir(parents=True, exist_ok=True)
            fh = lock_path.open("ab")
        except OSError as exc:
            raise LedgerUnavailableError(f"cannot lock {self.path}: {exc}") from exc
        with fh:
            deadline = time.monotonic() + self._lock_timeout_s
            while True:
                try:
                    _try_lock(fh)
                    break
                except OSError as exc:
                    if time.monotonic() >= deadline:
                        raise LedgerUnavailableError(
                            f"{self.path} stayed locked for {self._lock_timeout_s}s"
                        ) from exc
                    time.sleep(_LOCK_RETRY_S)
            try:
                self._repair_torn_tail()
                yield
            finally:
                _unlock(fh)

    def _withdraw(self, size: int) -> None:
        """Take back a record whose write failed, keeping a copy aside.

        The caller is about to reject. An "allow" left in the chain would be
        evidence of a decision nobody was given.
        """
        try:
            if not self.path.is_file() or self.path.stat().st_size <= size:
                return
            with self.path.open("r+b") as fh:
                fh.seek(size)
                left = fh.read()
                fh.truncate(size)
            with self._torn_path.open("ab") as fh:
                fh.write(left.rstrip(b"\n") + b"\n")
        except OSError:
            logger.exception("could not withdraw a failed write from %s", self.path)

    @property
    def _torn_path(self) -> Path:
        return self.path.with_name(self.path.name + ".torn")

    def _repair_torn_tail(self) -> None:
        """Deal with a last line that has no newline: a write that was cut short.

        ``append`` returns only after the newline is on disk, so no caller was
        ever given a decision for such a line. A complete record only needs its
        newline. An incomplete one is moved to ``<ledger>.torn``, never dropped,
        because it is still evidence that something was interrupted. A damaged
        line that *does* end in a newline is not ours to explain and is left for
        :meth:`EvidenceLedger.verify` to report.
        """
        try:
            tail, start = self._last_line()
            if not tail or b"\n" in tail:
                return
            if _parse(tail) is not None:
                with self.path.open("ab") as fh:
                    fh.write(b"\n")
                    _sync(fh)
                return
            with self._torn_path.open("ab") as fh:
                fh.write(tail + b"\n")
                _sync(fh)
            with self.path.open("r+b") as fh:
                fh.truncate(start)
                _sync(fh)
        except OSError as exc:
            raise LedgerUnavailableError(
                f"cannot repair {self.path}: {exc}"
            ) from exc
        logger.warning("interrupted ledger write moved to %s", self._torn_path)

    def _last_line(self) -> tuple[bytes, int]:
        """The last non-blank line and its offset, reading back from the end."""
        if not self.path.is_file():
            return b"", 0
        with self.path.open("rb") as fh:
            pos = fh.seek(0, os.SEEK_END)
            tail = b""
            while pos > 0:
                step = min(_TAIL_BLOCK, pos)
                pos -= step
                fh.seek(pos)
                tail = fh.read(step) + tail
                body = tail.rstrip()
                cut = body.rfind(b"\n")
                if body and cut >= 0:
                    return tail[cut + 1 :], pos + cut + 1
            return (tail, 0) if tail.strip() else (b"", 0)

    def append(self, record: LedgerRecord) -> None:
        try:
            self.path.parent.mkdir(parents=True, exist_ok=True)
            line = json.dumps(record.to_dict(), sort_keys=True, ensure_ascii=False)
            size = self.path.stat().st_size if self.path.is_file() else 0
            try:
                with self.path.open("ab") as fh:
                    fh.write(line.encode("utf-8") + b"\n")
                    _sync(fh)
            except OSError:
                self._withdraw(size)
                raise
        except OSError as exc:
            raise LedgerUnavailableError(
                f"cannot append to {self.path}: {exc}"
            ) from exc

    def read_all(self) -> Iterator[LedgerRecord]:
        if not self.path.is_file():
            return
        try:
            with self.path.open(encoding="utf-8") as fh:
                for lineno, line in enumerate(fh):
                    stripped = line.strip()
                    if not stripped:
                        continue
                    try:
                        yield LedgerRecord.from_dict(json.loads(stripped))
                    except (ValueError, KeyError) as exc:
                        raise LedgerIntegrityError(
                            lineno, f"unparseable record: {exc}"
                        ) from exc
        except OSError as exc:
            raise LedgerUnavailableError(f"cannot read {self.path}: {exc}") from exc

    def last(self) -> LedgerRecord | None:
        """The newest record, read from the end so the cost does not grow."""
        try:
            tail, _ = self._last_line()
        except OSError as exc:
            raise LedgerUnavailableError(f"cannot read {self.path}: {exc}") from exc
        if not tail:
            return None
        record = _parse(tail)
        if record is None:
            raise LedgerIntegrityError(self.count_lines() - 1, "unparseable record")
        return record

    def count_lines(self) -> int:
        """Lines holding anything, parseable or not."""
        with self.path.open("rb") as fh:
            return sum(1 for line in fh if line.strip())

    def count(self) -> int:
        return sum(1 for _ in self.read_all())


class MemoryStore:
    """In-memory backend, for tests and ephemeral runs."""

    def __init__(self) -> None:
        self._records: list[LedgerRecord] = []

    def append(self, record: LedgerRecord) -> None:
        self._records.append(record)

    def read_all(self) -> Iterator[LedgerRecord]:
        yield from self._records

    def last(self) -> LedgerRecord | None:
        return self._records[-1] if self._records else None

    def count(self) -> int:
        return len(self._records)


class EvidenceLedger:
    """Appends verdicts as a verifiable chain and detects tampering."""

    def __init__(
        self,
        store: LedgerStore,
        *,
        clock: Any = None,
    ) -> None:
        self.store = store
        self._clock = clock or (lambda: datetime.now(UTC))
        self._lock = threading.Lock()

    def append(self, verdict: Verdict) -> LedgerRecord:
        """Append a verdict. Raises :class:`LedgerUnavailableError` on failure.

        Reading the last record and writing the next one is a single step. Two
        writers that both read record 7 would both write record 8, and the chain
        would no longer verify. A store shared between processes takes part by
        offering ``exclusive()``.
        """
        if not self._lock.acquire(timeout=_LOCK_TIMEOUT_S):
            raise LedgerUnavailableError("another thread is still writing")
        try:
            return self._append_exclusively(verdict)
        finally:
            self._lock.release()

    def _append_exclusively(self, verdict: Verdict) -> LedgerRecord:
        exclusive = getattr(self.store, "exclusive", None)
        held: AbstractContextManager[None] = exclusive() if exclusive else nullcontext()
        with held:
            return self._append(verdict)

    def _append(self, verdict: Verdict) -> LedgerRecord:
        previous = self.store.last()
        record = LedgerRecord(
            sequence=0 if previous is None else previous.sequence + 1,
            verdict_hash=verdict.content_hash(),
            prev_hash=GENESIS_HASH if previous is None else previous.record_hash(),
            recorded_at=self._clock(),
            mandate_ref=verdict.mandate_ref,
            trace_id=verdict.trace_id,
            decision=str(verdict.decision),
            verdict=dict(verdict.to_dict()),
        )
        self.store.append(record)
        return record

    def verify(self) -> int:
        """Walk the whole chain. Returns the number of records verified.

        Raises :class:`LedgerIntegrityError` at the first inconsistency, naming
        the sequence number, so a dispute can point at a specific record.
        """
        expected_prev = GENESIS_HASH
        count = 0

        for expected_seq, record in enumerate(self.store.read_all()):
            if record.sequence != expected_seq:
                raise LedgerIntegrityError(
                    record.sequence,
                    f"out-of-order or missing record: expected sequence "
                    f"{expected_seq}",
                )
            if record.prev_hash != expected_prev:
                raise LedgerIntegrityError(
                    record.sequence,
                    "broken link: prev_hash does not match the preceding "
                    "record's hash",
                )
            recomputed = _verdict_hash_of(record.verdict)
            if recomputed is None:
                # Previously this was skipped, which made the tamper detector
                # commit the exact sin the project exists to catch: treating
                # "could not evaluate" as "no objection". Appending a value
                # rfc8785 cannot canonicalise (e.g. an out-of-domain integer)
                # made the check silently pass, so a rejection could be
                # rewritten as an allow and the chain still reported intact.
                raise LedgerIntegrityError(
                    record.sequence,
                    "verdict body is missing or cannot be canonicalised, so its "
                    "hash cannot be recomputed. Absence of a result is not "
                    "compliance here either.",
                )
            if recomputed != record.verdict_hash:
                raise LedgerIntegrityError(
                    record.sequence,
                    "verdict body does not match its recorded hash",
                )
            expected_prev = record.record_hash()
            count += 1

        return count

    def records(self) -> list[LedgerRecord]:
        return list(self.store.read_all())

    def for_mandate(self, mandate_ref: str) -> list[LedgerRecord]:
        """Every record anchored to one AP2 mandate. The dispute's raw material."""
        return [r for r in self.store.read_all() if r.mandate_ref == mandate_ref]

    def __len__(self) -> int:
        return self.store.count()


def _parse(line: bytes) -> LedgerRecord | None:
    """The record on one line, or ``None`` if the line does not hold one."""
    try:
        return LedgerRecord.from_dict(json.loads(line))
    except (ValueError, KeyError, TypeError):
        return None


def _sync(fh: IO[bytes]) -> None:
    """Put the bytes on disk, not only in the operating system's cache."""
    fh.flush()
    os.fsync(fh.fileno())


def _verdict_hash_of(body: dict[str, Any]) -> str | None:
    """Recompute a stored verdict body's digest, or None if it is absent.

    Mirrors ``Verdict.content_hash()``: JCS over the same dict. A record whose
    body was edited will not reproduce its ``verdict_hash``.

    Returns ``None`` when the body is absent or cannot be canonicalised.
    Callers must treat ``None`` as an integrity **failure**, never as a pass --
    see :meth:`EvidenceLedger.verify`.
    """
    if not body:
        return None
    try:
        return hashlib.sha256(rfc8785.dumps(body)).hexdigest()
    except (TypeError, ValueError):
        return None

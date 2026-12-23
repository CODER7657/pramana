"""Evidence ledger: chain integrity and tamper detection.

The tamper tests are the point. A hash chain that does not actually detect
modification is decoration, so each test mutates a stored record in a specific
way and asserts verification fails at the right sequence number.
"""

from __future__ import annotations

import hashlib
import json
import subprocess
import sys
import threading
from datetime import UTC, datetime
from pathlib import Path

import pytest

from pramana.kernel.ledger import chain_log
from pramana.kernel.ledger.chain_log import (
    GENESIS_HASH,
    EvidenceLedger,
    JsonlStore,
    LedgerIntegrityError,
    LedgerRecord,
    LedgerStore,
    LedgerUnavailableError,
    MemoryStore,
)
from pramana.kernel.verdict import (
    Obligation,
    ObligationSource,
    ObligationStatus,
    Verdict,
    build_verdict,
)

TRACE = "4bf92f3577b34da6a3ce929d0e0e4736"


def ref(seed: bytes = b"m") -> str:
    return hashlib.sha256(seed).hexdigest()


def verdict(
    *,
    status: ObligationStatus = ObligationStatus.SATISFIED,
    mandate_ref: str | None = None,
    policy: str = "p@1",
) -> Verdict:
    obligations = [
        Obligation(
            id="chain.verified",
            status=ObligationStatus.SATISFIED,
            source=ObligationSource.PROTOCOL,
            detail="ok",
        )
    ]
    if status is not ObligationStatus.SATISFIED:
        obligations.append(
            Obligation(
                id="mandate.budget",
                status=status,
                source=ObligationSource.MANDATE,
                detail="over cap",
            )
        )
    return build_verdict(
        obligations,
        policy_version=policy,
        declared_obligations=tuple(o.id for o in obligations),
        trace_id=TRACE,
        mandate_ref=mandate_ref or ref(),
    )


def fixed_clock(n: int = 0):
    base = datetime(2026, 8, 23, 12, 0, 0, tzinfo=UTC)
    return lambda: base.replace(second=n % 60)


# ---------------------------------------------------------------------------
# Chain construction
# ---------------------------------------------------------------------------


class TestChain:
    def test_first_record_links_to_genesis(self) -> None:
        ledger = EvidenceLedger(MemoryStore())
        record = ledger.append(verdict())
        assert record.sequence == 0
        assert record.prev_hash == GENESIS_HASH

    def test_records_link_to_their_predecessor(self) -> None:
        ledger = EvidenceLedger(MemoryStore())
        first = ledger.append(verdict())
        second = ledger.append(verdict())
        assert second.sequence == 1
        assert second.prev_hash == first.record_hash()

    def test_verify_walks_a_clean_chain(self) -> None:
        ledger = EvidenceLedger(MemoryStore())
        for _ in range(20):
            ledger.append(verdict())
        assert ledger.verify() == 20
        assert len(ledger) == 20

    def test_empty_ledger_verifies(self) -> None:
        assert EvidenceLedger(MemoryStore()).verify() == 0

    def test_record_binds_the_verdict_hash(self) -> None:
        v = verdict()
        record = EvidenceLedger(MemoryStore()).append(v)
        assert record.verdict_hash == v.content_hash()

    def test_decision_and_anchor_are_denormalised(self) -> None:
        v = verdict(status=ObligationStatus.VIOLATED, mandate_ref=ref(b"x"))
        record = EvidenceLedger(MemoryStore()).append(v)
        assert record.decision == "reject"
        assert record.mandate_ref == ref(b"x")
        assert record.trace_id == TRACE

    def test_record_hash_is_deterministic(self) -> None:
        record = EvidenceLedger(MemoryStore(), clock=fixed_clock()).append(verdict())
        assert record.record_hash() == record.record_hash()
        assert len(record.record_hash()) == 64

    def test_verdict_hash_is_independent_of_ledger_position(self) -> None:
        """The same decision must hash identically wherever it lands."""
        ledger = EvidenceLedger(MemoryStore())
        v = verdict()
        first = ledger.append(v)
        for _ in range(5):
            ledger.append(verdict())
        later = ledger.append(v)
        assert first.verdict_hash == later.verdict_hash
        assert first.record_hash() != later.record_hash()


# ---------------------------------------------------------------------------
# Tamper detection -- the reason the chain exists
# ---------------------------------------------------------------------------


class TestTamperDetection:
    def _seed(self, store: LedgerStore, n: int = 3) -> EvidenceLedger:
        ledger = EvidenceLedger(store)
        for _ in range(n):
            ledger.append(verdict())
        assert ledger.verify() == n
        return ledger

    def test_altered_verdict_body_is_detected(self) -> None:
        store = MemoryStore()
        ledger = EvidenceLedger(store)
        ledger.append(verdict())
        ledger.append(verdict(status=ObligationStatus.VIOLATED))  # a real REJECT
        ledger.append(verdict())
        assert ledger.verify() == 3
        original = store._records[1]
        assert original.decision == "reject"
        tampered = dict(original.verdict)
        tampered["decision"] = "allow"
        store._records[1] = LedgerRecord(
            sequence=original.sequence,
            verdict_hash=original.verdict_hash,
            prev_hash=original.prev_hash,
            recorded_at=original.recorded_at,
            mandate_ref=original.mandate_ref,
            trace_id=original.trace_id,
            decision="allow",
            verdict=tampered,
        )
        with pytest.raises(LedgerIntegrityError, match="does not match its recorded"):
            ledger.verify()

    def test_deleted_record_is_detected(self) -> None:
        store = MemoryStore()
        ledger = self._seed(store, 4)
        del store._records[2]
        with pytest.raises(LedgerIntegrityError) as exc:
            ledger.verify()
        assert exc.value.sequence == 3

    def test_reordered_records_are_detected(self) -> None:
        store = MemoryStore()
        ledger = self._seed(store, 4)
        store._records[1], store._records[2] = (
            store._records[2],
            store._records[1],
        )
        with pytest.raises(LedgerIntegrityError):
            ledger.verify()

    def test_broken_link_is_detected(self) -> None:
        store = MemoryStore()
        ledger = self._seed(store)
        original = store._records[2]
        store._records[2] = LedgerRecord(
            sequence=original.sequence,
            verdict_hash=original.verdict_hash,
            prev_hash=GENESIS_HASH,  # re-point at genesis
            recorded_at=original.recorded_at,
            mandate_ref=original.mandate_ref,
            trace_id=original.trace_id,
            decision=original.decision,
            verdict=original.verdict,
        )
        with pytest.raises(LedgerIntegrityError, match="broken link"):
            ledger.verify()

    def test_truncation_at_the_tail_is_not_detectable_by_the_chain_alone(self) -> None:
        """Honest limitation, asserted so it is not mistaken for a guarantee.

        Removing records from the *end* leaves a shorter but internally valid
        chain. Detecting that needs an external anchor -- a countersigned head,
        or a published checkpoint. Not yet implemented; stated in the README.
        """
        store = MemoryStore()
        ledger = self._seed(store, 5)
        del store._records[4]
        assert ledger.verify() == 4  # still verifies -- this is the limitation


# ---------------------------------------------------------------------------
# Persistence
# ---------------------------------------------------------------------------


class TestJsonlStore:
    def test_roundtrip_through_disk(self, tmp_path: Path) -> None:
        path = tmp_path / "ledger.jsonl"
        ledger = EvidenceLedger(JsonlStore(path))
        for _ in range(5):
            ledger.append(verdict())
        reopened = EvidenceLedger(JsonlStore(path))
        assert reopened.verify() == 5
        assert len(reopened) == 5

    def test_one_json_object_per_line(self, tmp_path: Path) -> None:
        path = tmp_path / "ledger.jsonl"
        ledger = EvidenceLedger(JsonlStore(path))
        for _ in range(3):
            ledger.append(verdict())
        lines = path.read_text(encoding="utf-8").strip().split("\n")
        assert len(lines) == 3
        for line in lines:
            assert json.loads(line)["record_hash"]

    def test_appends_do_not_rewrite_history(self, tmp_path: Path) -> None:
        path = tmp_path / "ledger.jsonl"
        ledger = EvidenceLedger(JsonlStore(path))
        ledger.append(verdict())
        first_line = path.read_text(encoding="utf-8").split("\n")[0]
        ledger.append(verdict())
        assert path.read_text(encoding="utf-8").split("\n")[0] == first_line

    def test_on_disk_tampering_is_detected(self, tmp_path: Path) -> None:
        path = tmp_path / "ledger.jsonl"
        ledger = EvidenceLedger(JsonlStore(path))
        ledger.append(verdict())
        ledger.append(verdict(status=ObligationStatus.VIOLATED))  # a real REJECT
        ledger.append(verdict())
        lines = path.read_text(encoding="utf-8").strip().split("\n")
        row = json.loads(lines[1])
        assert row["verdict"]["decision"] == "reject"
        row["verdict"]["decision"] = "allow"
        lines[1] = json.dumps(row, sort_keys=True)
        path.write_text("\n".join(lines) + "\n", encoding="utf-8")
        with pytest.raises(LedgerIntegrityError):
            EvidenceLedger(JsonlStore(path)).verify()

    def test_corrupt_line_raises_integrity_error(self, tmp_path: Path) -> None:
        path = tmp_path / "ledger.jsonl"
        path.write_text('{"not": "a record"}\n', encoding="utf-8")
        with pytest.raises(LedgerIntegrityError, match="unparseable"):
            EvidenceLedger(JsonlStore(path)).verify()

    def test_blank_lines_are_tolerated(self, tmp_path: Path) -> None:
        path = tmp_path / "ledger.jsonl"
        ledger = EvidenceLedger(JsonlStore(path))
        ledger.append(verdict())
        with path.open("a", encoding="utf-8") as fh:
            fh.write("\n\n")
        assert EvidenceLedger(JsonlStore(path)).verify() == 1

    def test_missing_file_reads_as_empty(self, tmp_path: Path) -> None:
        assert EvidenceLedger(JsonlStore(tmp_path / "absent.jsonl")).verify() == 0

    def test_unwritable_path_raises_unavailable_not_silent_success(
        self, tmp_path: Path
    ) -> None:
        blocker = tmp_path / "blocker"
        blocker.write_text("i am a file", encoding="utf-8")
        ledger = EvidenceLedger(JsonlStore(blocker / "nested" / "ledger.jsonl"))
        with pytest.raises(LedgerUnavailableError):
            ledger.append(verdict())


# ---------------------------------------------------------------------------
# Several writers, and writes that were cut short
# ---------------------------------------------------------------------------

WRITER = """
import sys
from pramana.cli import _legitimate
from pramana.kernel.ledger.chain_log import EvidenceLedger, JsonlStore
ledger = EvidenceLedger(JsonlStore(sys.argv[1]))
for _ in range(15):
    ledger.append(_legitimate())
"""


class TestConcurrentWriters:
    @pytest.mark.parametrize("kind", ["memory", "jsonl", "jsonl-separate"])
    def test_threads_keep_one_chain(self, tmp_path: Path, kind: str) -> None:
        path = tmp_path / "ledger.jsonl"
        shared = EvidenceLedger(MemoryStore() if kind == "memory" else JsonlStore(path))
        start = threading.Barrier(6)

        def work() -> None:
            ledger = (
                EvidenceLedger(JsonlStore(path)) if kind == "jsonl-separate" else shared
            )
            start.wait()
            for _ in range(10):
                ledger.append(verdict())

        threads = [threading.Thread(target=work) for _ in range(6)]
        for t in threads:
            t.start()
        for t in threads:
            t.join(timeout=60)
        checked = EvidenceLedger(JsonlStore(path)) if kind != "memory" else shared
        assert checked.verify() == 60

    def test_processes_keep_one_chain(self, tmp_path: Path) -> None:
        path = tmp_path / "ledger.jsonl"
        writers = [
            subprocess.Popen([sys.executable, "-c", WRITER, str(path)])  # noqa: S603
            for _ in range(3)
        ]
        assert [w.wait(timeout=60) for w in writers] == [0, 0, 0]
        assert EvidenceLedger(JsonlStore(path)).verify() == 45

    def test_a_held_lock_is_unavailable_and_not_a_hang(self, tmp_path: Path) -> None:
        path = tmp_path / "ledger.jsonl"
        blocked = EvidenceLedger(JsonlStore(path, lock_timeout_s=0.05))
        with (
            JsonlStore(path).exclusive(),
            pytest.raises(LedgerUnavailableError, match="locked"),
        ):
            blocked.append(verdict())
        blocked.append(verdict())
        assert blocked.verify() == 1


    def test_a_stalled_thread_does_not_hold_up_the_rest(
        self, monkeypatch: pytest.MonkeyPatch
    ) -> None:
        monkeypatch.setattr(chain_log, "_LOCK_TIMEOUT_S", 0.05)
        entered, release = threading.Event(), threading.Event()

        class StalledStore(MemoryStore):
            def append(self, record: LedgerRecord) -> None:
                entered.set()
                release.wait(30)
                super().append(record)

        ledger = EvidenceLedger(StalledStore())
        stalled = threading.Thread(target=ledger.append, args=(verdict(),))
        stalled.start()
        assert entered.wait(30)
        try:
            with pytest.raises(LedgerUnavailableError, match="another thread"):
                ledger.append(verdict())
        finally:
            release.set()
            stalled.join(timeout=30)
        assert ledger.append(verdict()).sequence == 1


class TestInterruptedWrites:
    def _ledger(self, path: Path, n: int = 3) -> EvidenceLedger:
        ledger = EvidenceLedger(JsonlStore(path))
        for _ in range(n):
            ledger.append(verdict())
        return ledger

    def test_an_incomplete_line_is_set_aside_not_lost(self, tmp_path: Path) -> None:
        path = tmp_path / "ledger.jsonl"
        ledger = self._ledger(path)
        whole = path.read_bytes()
        last = whole.splitlines(keepends=True)[-1]
        path.write_bytes(whole[:-40])
        ledger.append(verdict())
        assert ledger.verify() == 3
        torn = tmp_path / "ledger.jsonl.torn"
        assert torn.read_bytes() == last[:-40] + b"\n"

    def test_a_record_that_only_lost_its_newline_is_kept(self, tmp_path: Path) -> None:
        path = tmp_path / "ledger.jsonl"
        ledger = self._ledger(path)
        path.write_bytes(path.read_bytes().rstrip(b"\n"))
        ledger.append(verdict())
        assert ledger.verify() == 4
        assert not (tmp_path / "ledger.jsonl.torn").exists()

    def test_a_first_write_cut_short_restarts_at_genesis(self, tmp_path: Path) -> None:
        path = tmp_path / "ledger.jsonl"
        path.write_bytes(b'{"decision": "al')
        assert EvidenceLedger(JsonlStore(path)).append(verdict()).sequence == 0

    def test_a_write_that_never_reached_the_disk_is_withdrawn(
        self, tmp_path: Path, monkeypatch: pytest.MonkeyPatch
    ) -> None:
        """The payment is rejected, so no "allow" may stay in the chain."""
        path = tmp_path / "ledger.jsonl"
        ledger = self._ledger(path)
        before = path.read_bytes()

        def disk_full(_fd: int) -> None:
            raise OSError(28, "No space left on device")

        with monkeypatch.context() as m:
            m.setattr(chain_log.os, "fsync", disk_full)
            with pytest.raises(LedgerUnavailableError):
                ledger.append(verdict())
        assert path.read_bytes() == before
        kept = json.loads((tmp_path / "ledger.jsonl.torn").read_bytes())
        assert kept["sequence"] == 3
        assert ledger.append(verdict()).sequence == 3
        assert ledger.verify() == 4

    @pytest.mark.parametrize("trailing", [b"", b"  ", b"\n  "])
    def test_a_damaged_finished_line_is_never_repaired(
        self, tmp_path: Path, trailing: bytes
    ) -> None:
        """It ends in a newline, so it is not an interrupted write of ours."""
        path = tmp_path / "ledger.jsonl"
        ledger = self._ledger(path)
        damaged = path.read_bytes() + b'{"decision": "allow"}\n' + trailing
        path.write_bytes(damaged)
        with pytest.raises(LedgerIntegrityError, match="unparseable"):
            ledger.append(verdict())
        assert path.read_bytes() == damaged

    @pytest.mark.parametrize("size", [10, 8191, 8192, 8193, 30_000])
    def test_last_finds_a_record_of_any_length(self, tmp_path: Path, size: int) -> None:
        ledger = self._ledger(tmp_path / "ledger.jsonl", 2)
        ledger.append(verdict(policy="p" * size))
        last = ledger.store.last()
        assert last is not None
        assert last.sequence == 2
        assert last.verdict["policy_version"] == "p" * size


# ---------------------------------------------------------------------------
# Querying for a dispute
# ---------------------------------------------------------------------------


class TestQuery:
    def test_for_mandate_selects_only_that_anchor(self) -> None:
        ledger = EvidenceLedger(MemoryStore())
        target = ref(b"target")
        ledger.append(verdict(mandate_ref=target))
        ledger.append(verdict(mandate_ref=ref(b"other")))
        ledger.append(verdict(mandate_ref=target, status=ObligationStatus.VIOLATED))
        selected = ledger.for_mandate(target)
        assert len(selected) == 2
        assert {r.decision for r in selected} == {"allow", "reject"}

    def test_for_mandate_preserves_chain_order(self) -> None:
        ledger = EvidenceLedger(MemoryStore())
        target = ref(b"t")
        for _ in range(4):
            ledger.append(verdict(mandate_ref=target))
        assert [r.sequence for r in ledger.for_mandate(target)] == [0, 1, 2, 3]

    def test_unknown_mandate_returns_empty(self) -> None:
        ledger = EvidenceLedger(MemoryStore())
        ledger.append(verdict())
        assert ledger.for_mandate(ref(b"nope")) == []


# ---------------------------------------------------------------------------
# Record validation
# ---------------------------------------------------------------------------


class TestRecordValidation:
    @pytest.mark.parametrize("bad", ["", "xyz", "A" * 64, "a" * 63])
    def test_invalid_digests_rejected(self, bad: str) -> None:
        with pytest.raises(ValueError, match="hex digest"):
            LedgerRecord(
                sequence=0,
                verdict_hash=bad,
                prev_hash=GENESIS_HASH,
                recorded_at=datetime.now(UTC),
                mandate_ref=ref(),
                trace_id=TRACE,
                decision="allow",
                verdict={},
            )

    def test_naive_timestamp_rejected(self) -> None:
        with pytest.raises(ValueError, match="timezone-aware"):
            LedgerRecord(
                sequence=0,
                verdict_hash=ref(),
                prev_hash=GENESIS_HASH,
                recorded_at=datetime(2026, 8, 23),  # noqa: DTZ001
                mandate_ref=ref(),
                trace_id=TRACE,
                decision="allow",
                verdict={},
            )

    def test_negative_sequence_rejected(self) -> None:
        with pytest.raises(ValueError, match="non-negative"):
            LedgerRecord(
                sequence=-1,
                verdict_hash=ref(),
                prev_hash=GENESIS_HASH,
                recorded_at=datetime.now(UTC),
                mandate_ref=ref(),
                trace_id=TRACE,
                decision="allow",
                verdict={},
            )

    def test_record_is_frozen(self) -> None:
        record = EvidenceLedger(MemoryStore()).append(verdict())
        with pytest.raises((AttributeError, TypeError)):
            record.decision = "allow"  # type: ignore[misc]


class TestCannotRecomputeIsNotAPass:
    """Review finding: verify() treated 'cannot recompute' as 'no objection'.

    That is the exact sin the project exists to catch, committed inside the
    function whose job is catching it. Both attacks below previously reported
    the chain intact.
    """

    def _seeded(self, tmp_path: Path) -> Path:
        path = tmp_path / "ledger.jsonl"
        ledger = EvidenceLedger(JsonlStore(path))
        ledger.append(verdict())
        ledger.append(verdict(status=ObligationStatus.VIOLATED))
        ledger.append(verdict())
        assert ledger.verify() == 3
        return path

    def _rewrite(self, path: Path, index: int, mutate: object) -> None:
        lines = path.read_text(encoding="utf-8").strip().split("\n")
        row = json.loads(lines[index])
        mutate(row)  # type: ignore[operator]
        lines[index] = json.dumps(row, sort_keys=True)
        path.write_text("\n".join(lines) + "\n", encoding="utf-8")

    def test_deleting_the_verdict_body_is_detected(self, tmp_path: Path) -> None:
        path = self._seeded(tmp_path)
        self._rewrite(path, 1, lambda r: r.pop("verdict"))
        with pytest.raises(LedgerIntegrityError, match=r"cannot be recomputed|missing"):
            EvidenceLedger(JsonlStore(path)).verify()

    def test_uncanonicalisable_body_is_detected(self, tmp_path: Path) -> None:
        """Append an out-of-domain integer so rfc8785 raises.

        Previously: _verdict_hash_of caught the error, returned None, the check
        was skipped, and a rejection rewritten as an allow passed verification.
        """
        path = self._seeded(tmp_path)

        def mutate(row: dict) -> None:  # type: ignore[type-arg]
            row["verdict"]["decision"] = "allow"
            row["verdict"]["pad"] = 2**63

        self._rewrite(path, 1, mutate)
        with pytest.raises(LedgerIntegrityError):
            EvidenceLedger(JsonlStore(path)).verify()

    def test_a_clean_chain_still_verifies(self, tmp_path: Path) -> None:
        """The stricter check must not reject honest records."""
        assert EvidenceLedger(JsonlStore(self._seeded(tmp_path))).verify() == 3

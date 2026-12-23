"""Durable payment state for processes on one machine.

Nonces are kept forever on purpose. Use a local filesystem, never a network
filesystem. A crash after reserve() leaves money held until release().
"""

from __future__ import annotations

import sqlite3
from collections.abc import Iterator, Sequence
from contextlib import closing, contextmanager
from dataclasses import dataclass
from pathlib import Path
from typing import Protocol
from uuid import uuid4

_MAX_UNITS = 2**53


class StateUnavailableError(Exception):
    """Payment state could not be read or written."""


@dataclass(frozen=True, slots=True)
class Hold:
    key: str
    amount: int
    cap: int


class PaymentState(Protocol):
    """What a gate needs to remember. Every method may raise StateUnavailableError."""

    def claim_nonce(self, nonce: str) -> bool: ...

    def fits(self, holds: Sequence[Hold]) -> bool: ...

    def reserve(
        self, holds: Sequence[Hold], *, reservation_id: str | None = None
    ) -> str | None: ...

    def release(self, reservation_id: str) -> bool: ...


def _validate_text(value: object) -> None:
    if not isinstance(value, str) or not value:
        raise ValueError("Expected a nonempty string")


def _validate_units(value: object, minimum: int) -> None:
    if isinstance(value, bool) or not isinstance(value, int):
        raise ValueError("Expected integer minor units")  # noqa: TRY004
    if not minimum <= value <= _MAX_UNITS:
        raise ValueError("Minor units out of range")


def _prepare(
    holds: Sequence[Hold],
) -> tuple[tuple[Hold, ...], dict[str, tuple[int, int]]]:
    rows = tuple(holds)
    if not rows:
        raise ValueError("Expected at least one hold")

    limits: dict[str, tuple[int, int]] = {}
    for hold in rows:
        _validate_text(hold.key)
        _validate_units(hold.amount, 1)
        _validate_units(hold.cap, 0)
        amount, cap = limits.get(hold.key, (0, hold.cap))
        limits[hold.key] = (amount + hold.amount, min(cap, hold.cap))
    return rows, limits


def _spent(db: sqlite3.Connection, key: str) -> int:
    # Successful reservations bound each key's total before inserting rows.
    row = db.execute(
        "SELECT COALESCE(SUM(amount), 0) FROM holds WHERE key = ?", (key,)
    ).fetchone()
    total: int = row[0]
    return total


def _fits(db: sqlite3.Connection, limits: dict[str, tuple[int, int]]) -> bool:
    return all(_spent(db, key) + amount <= cap for key, (amount, cap) in limits.items())


class SqliteState:
    def __init__(self, path: Path | str, *, timeout_s: float = 5.0) -> None:
        try:
            database = Path(path).absolute()
            database.parent.mkdir(parents=True, exist_ok=True)
            self._uri = database.as_uri()
        except OSError as exc:
            raise StateUnavailableError("Could not prepare payment state path") from exc
        self._timeout_s = timeout_s
        with self._transaction(write=True, create=True) as db:
            db.execute("CREATE TABLE IF NOT EXISTS nonces (nonce TEXT PRIMARY KEY)")
            db.execute(
                "CREATE TABLE IF NOT EXISTS holds ("
                "reservation_id TEXT NOT NULL, key TEXT NOT NULL, "
                "amount INTEGER NOT NULL)"
            )
            db.execute("CREATE INDEX IF NOT EXISTS holds_key ON holds (key)")
            db.execute(
                "CREATE INDEX IF NOT EXISTS holds_reservation ON holds (reservation_id)"
            )

    @contextmanager
    def _transaction(
        self, *, write: bool, create: bool = False
    ) -> Iterator[sqlite3.Connection]:
        mode = "rwc" if create else "rw"
        try:
            with closing(
                sqlite3.connect(
                    f"{self._uri}?mode={mode}",
                    uri=True,
                    isolation_level=None,
                    timeout=self._timeout_s,
                )
            ) as db:
                db.execute("PRAGMA synchronous=FULL")
                with db:
                    db.execute("BEGIN IMMEDIATE" if write else "BEGIN")
                    # Refuse databases configured for a different journal mode.
                    if db.execute("PRAGMA journal_mode").fetchone()[0] != "delete":
                        raise sqlite3.OperationalError("Expected DELETE journal mode")
                    yield db
        except (sqlite3.Error, OSError) as exc:
            raise StateUnavailableError("Payment state is unavailable") from exc

    def claim_nonce(self, nonce: str) -> bool:
        _validate_text(nonce)
        with self._transaction(write=True) as db:
            cursor = db.execute(
                "INSERT INTO nonces VALUES (?) ON CONFLICT(nonce) DO NOTHING",
                (nonce,),
            )
            return cursor.rowcount == 1

    def fits(self, holds: Sequence[Hold]) -> bool:
        _, limits = _prepare(holds)
        with self._transaction(write=False) as db:
            return _fits(db, limits)

    def reserve(
        self, holds: Sequence[Hold], *, reservation_id: str | None = None
    ) -> str | None:
        rows, limits = _prepare(holds)
        if reservation_id is None:
            reservation_id = uuid4().hex
        _validate_text(reservation_id)
        with self._transaction(write=True) as db:
            if not _fits(db, limits):
                return None
            if (
                db.execute(
                    "SELECT 1 FROM holds WHERE reservation_id = ?", (reservation_id,)
                ).fetchone()
                is not None
            ):
                raise sqlite3.IntegrityError("Reservation ID already exists")
            db.executemany(
                "INSERT INTO holds VALUES (?, ?, ?)",
                ((reservation_id, hold.key, hold.amount) for hold in rows),
            )
            return reservation_id

    def release(self, reservation_id: str) -> bool:
        with self._transaction(write=True) as db:
            cursor = db.execute(
                "DELETE FROM holds WHERE reservation_id = ?", (reservation_id,)
            )
            return cursor.rowcount > 0

    def spent(self, key: str) -> int:
        _validate_text(key)
        with self._transaction(write=False) as db:
            return _spent(db, key)

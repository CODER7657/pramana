"""Durable payment state shared by gates connected to PostgreSQL."""

from __future__ import annotations

from collections.abc import Iterator, Sequence
from contextlib import contextmanager
from math import ceil
from typing import TYPE_CHECKING, Any
from uuid import uuid4

from pramana.kernel.state import Hold, StateUnavailableError, _prepare, _validate_text

if TYPE_CHECKING:
    from psycopg import Connection


_WRITE_LOCK = 0x5052414D414E41


def _reject_nul(value: str) -> None:
    if "\x00" in value:
        raise ValueError("PostgreSQL text cannot contain NUL")


def _spent(db: Connection[tuple[Any, ...]], key: str) -> int:
    row = db.execute(
        "SELECT COALESCE(SUM(amount), 0) FROM pramana_holds WHERE key = %s", (key,)
    ).fetchone()
    if row is None:
        raise StateUnavailableError("PostgreSQL did not return a held total")
    return int(row[0])


def _fits(
    db: Connection[tuple[Any, ...]], limits: dict[str, tuple[int, int]]
) -> bool:
    return all(_spent(db, key) + amount <= cap for key, (amount, cap) in limits.items())


class PostgresState:
    def __init__(self, dsn: str, *, timeout_s: float = 5.0) -> None:
        self._dsn = dsn
        self._connect_timeout = max(2, ceil(timeout_s))
        self._timeout_ms = str(max(1, ceil(timeout_s * 1000)))
        with self._transaction(write=True) as db:
            db.execute(
                "CREATE TABLE IF NOT EXISTS pramana_nonces (nonce TEXT PRIMARY KEY)"
            )
            db.execute(
                "CREATE TABLE IF NOT EXISTS pramana_holds ("
                "reservation_id TEXT NOT NULL, key TEXT NOT NULL, "
                "amount BIGINT NOT NULL)"
            )
            db.execute(
                "CREATE INDEX IF NOT EXISTS pramana_holds_key ON pramana_holds (key)"
            )
            db.execute(
                "CREATE INDEX IF NOT EXISTS pramana_holds_reservation "
                "ON pramana_holds (reservation_id)"
            )

    @contextmanager
    def _transaction(self, *, write: bool) -> Iterator[Connection[tuple[Any, ...]]]:
        try:
            import psycopg  # noqa: PLC0415
        except ImportError:
            raise ImportError(
                "PostgreSQL state requires pip install pramana[postgres]"
            ) from None
        try:
            with psycopg.connect(
                self._dsn, connect_timeout=self._connect_timeout
            ) as db:
                db.isolation_level = psycopg.IsolationLevel.READ_COMMITTED
                db.execute(
                    "SELECT set_config('statement_timeout', %s, true), "
                    "set_config('lock_timeout', %s, true), "
                    "set_config('synchronous_commit', 'on', true)",
                    (self._timeout_ms, self._timeout_ms),
                )
                if write:
                    # At READ COMMITTED, statements after the lock see the last writer's
                    # commit, making the budget check and insert atomic across gates.
                    db.execute("SELECT pg_advisory_xact_lock(%s)", (_WRITE_LOCK,))
                if db.execute("SHOW transaction_read_only").fetchone() != ("off",):
                    raise StateUnavailableError(
                        "Payment state requires a writable server"
                    )
                yield db
        except (psycopg.Error, OSError):
            raise StateUnavailableError(
                "PostgreSQL payment state is unavailable"
            ) from None

    def claim_nonce(self, nonce: str) -> bool:
        _validate_text(nonce)
        _reject_nul(nonce)
        with self._transaction(write=True) as db:
            cursor = db.execute(
                "INSERT INTO pramana_nonces VALUES (%s) ON CONFLICT (nonce) DO NOTHING",
                (nonce,),
            )
            count: int = cursor.rowcount
            return count == 1

    def fits(self, holds: Sequence[Hold]) -> bool:
        _, limits = _prepare(holds)
        for key in limits:
            _reject_nul(key)
        with self._transaction(write=False) as db:
            return _fits(db, limits)

    def reserve(
        self, holds: Sequence[Hold], *, reservation_id: str | None = None
    ) -> str | None:
        rows, limits = _prepare(holds)
        for key in limits:
            _reject_nul(key)
        if reservation_id is None:
            reservation_id = uuid4().hex
        _validate_text(reservation_id)
        _reject_nul(reservation_id)
        with self._transaction(write=True) as db:
            if db.execute(
                "SELECT 1 FROM pramana_holds WHERE reservation_id = %s",
                (reservation_id,),
            ).fetchone() is not None:
                raise StateUnavailableError("Reservation ID already exists")
            if not _fits(db, limits):
                return None
            db.cursor().executemany(
                "INSERT INTO pramana_holds VALUES (%s, %s, %s)",
                [(reservation_id, hold.key, hold.amount) for hold in rows],
            )
            return reservation_id

    def release(self, reservation_id: str) -> bool:
        # SQLite treats a non-string identifier as a miss.
        if isinstance(reservation_id, str):
            _reject_nul(reservation_id)
        with self._transaction(write=True) as db:
            cursor = db.execute(
                "DELETE FROM pramana_holds WHERE reservation_id = %s",
                (reservation_id if isinstance(reservation_id, str) else None,),
            )
            count: int = cursor.rowcount
            return count > 0

    def spent(self, key: str) -> int:
        _validate_text(key)
        _reject_nul(key)
        with self._transaction(write=False) as db:
            return _spent(db, key)

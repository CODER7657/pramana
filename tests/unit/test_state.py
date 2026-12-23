from __future__ import annotations

import sqlite3
import subprocess
import sys
import threading
import time
from concurrent.futures import ThreadPoolExecutor
from contextlib import closing
from dataclasses import FrozenInstanceError
from pathlib import Path
from typing import cast

import pytest

from pramana.kernel.state import Hold, SqliteState, StateUnavailableError


def test_reopen_and_release(tmp_path: Path) -> None:
    path = tmp_path / "space # %" / "state.db"
    state = SqliteState(str(path))
    holds = [Hold("a", 2, 5), Hold("a", 3, 5), Hold("b", 1, 1)]
    assert state.claim_nonce("nonce")
    assert state.fits(holds)
    assert state.spent("a") == 0
    reservation = state.reserve(holds)
    assert reservation is not None

    reopened = SqliteState(path)
    assert not reopened.claim_nonce("nonce")
    assert reopened.spent("a") == 5
    assert reopened.spent("b") == 1
    assert not reopened.fits(holds)
    assert not reopened.release("unknown")
    assert reopened.release(reservation)
    assert not reopened.release(reservation)
    assert reopened.spent("a") == reopened.spent("b") == 0
    path.unlink()


def test_hold_is_frozen_and_slotted() -> None:
    hold = Hold("a", 1, 1)
    assert not hasattr(hold, "__dict__")
    with pytest.raises(FrozenInstanceError):
        setattr(hold, "amount", 2)  # noqa: B010


def test_rejected_batch_leaves_no_rows(tmp_path: Path) -> None:
    state = SqliteState(tmp_path / "state.db")
    holds = [Hold("b", 1, 1), Hold("a", 2, 3), Hold("a", 2, 10)]
    assert not state.fits(holds)
    assert state.reserve(holds) is None
    assert state.spent("a") == state.spent("b") == 0
    assert state.reserve([Hold("a", 1, 0)]) is None


def test_exact_integer_boundary(tmp_path: Path) -> None:
    state = SqliteState(tmp_path / "state.db")
    limit = 2**53
    assert state.reserve([Hold("a", limit - 1, limit)]) is not None
    assert state.reserve([Hold("a", 1, limit)]) is not None
    assert state.spent("a") == limit
    assert state.reserve([Hold("a", 1, limit)]) is None
    assert state.reserve([Hold("b", limit, limit)] * 1024) is None
    assert state.spent("b") == 0


@pytest.mark.parametrize("value", ["", 0, None])
def test_invalid_nonce_and_key_before_open(tmp_path: Path, value: object) -> None:
    path = tmp_path / "state.db"
    state = SqliteState(path)
    path.unlink()
    invalid = cast(str, value)
    with pytest.raises(ValueError):
        state.claim_nonce(invalid)
    with pytest.raises(ValueError):
        state.spent(invalid)
    with pytest.raises(ValueError):
        state.reserve([Hold(invalid, 1, 1)])
    with pytest.raises(ValueError):
        state.fits([Hold(invalid, 1, 1)])


@pytest.mark.parametrize(
    ("amount", "cap"),
    [
        (0, 1),
        (-1, 1),
        (1, -1),
        (True, 1),
        (1, False),
        (0.5, 1),
        (1, "1"),
        (2**53 + 1, 1),
        (1, 2**53 + 1),
    ],
)
def test_invalid_units_before_open(tmp_path: Path, amount: object, cap: object) -> None:
    path = tmp_path / "state.db"
    state = SqliteState(path)
    path.unlink()
    holds = [Hold("a", cast(int, amount), cast(int, cap))]
    with pytest.raises(ValueError):
        state.reserve(holds)
    with pytest.raises(ValueError):
        state.fits(holds)


def test_empty_holds_before_open(tmp_path: Path) -> None:
    path = tmp_path / "state.db"
    state = SqliteState(path)
    path.unlink()
    with pytest.raises(ValueError):
        state.reserve([])
    with pytest.raises(ValueError):
        state.fits([])


def test_thread_race(tmp_path: Path) -> None:
    state = SqliteState(tmp_path / "state.db")
    start = threading.Barrier(16, timeout=15)

    def compete() -> tuple[bool, bool]:
        start.wait()
        claimed = state.claim_nonce("nonce")
        reserved = state.reserve([Hold("a", 3, 16)]) is not None
        assert state.spent("a") <= 16
        return claimed, reserved

    with ThreadPoolExecutor(max_workers=16) as pool:
        futures = [pool.submit(compete) for _ in range(16)]
        results = [future.result(timeout=30) for future in futures]
    assert sum(claimed for claimed, _ in results) == 1
    assert sum(reserved for _, reserved in results) == 5
    assert state.spent("a") == 15


_PROCESS = """
import sys
import time
from pathlib import Path
from pramana.kernel.state import Hold, SqliteState

db, go, ready = map(Path, sys.argv[1:])
state = SqliteState(db)
ready.touch()
deadline = time.monotonic() + 45
while not go.exists():
    if time.monotonic() >= deadline:
        raise TimeoutError("start signal missing")
    time.sleep(0.01)
won = state.claim_nonce("nonce")
reserved = state.reserve([Hold("a", 3, 7)]) is not None
print(int(won), int(reserved))
"""


def test_process_race(tmp_path: Path) -> None:
    path = tmp_path / "state.db"
    state = SqliteState(path)
    go = tmp_path / "go"
    ready = [tmp_path / f"ready-{index}" for index in range(4)]
    children: list[subprocess.Popen[str]] = []
    results: list[list[str]] = []
    try:
        for marker in ready:
            children.append(
                subprocess.Popen(  # noqa: S603
                    [sys.executable, "-c", _PROCESS, str(path), str(go), str(marker)],
                    stdout=subprocess.PIPE,
                    stderr=subprocess.PIPE,
                    text=True,
                )
            )
        deadline = time.monotonic() + 30
        while not all(marker.exists() for marker in ready):
            assert time.monotonic() < deadline
            assert all(child.poll() is None for child in children)
            time.sleep(0.01)
        go.touch()
        for child in children:
            stdout, stderr = child.communicate(timeout=60)
            assert child.returncode == 0, stderr
            results.append(stdout.split())
    finally:
        for child in children:
            if child.poll() is None:
                child.kill()
            child.communicate(timeout=60)
    assert sum(int(won) for won, _ in results) == 1
    assert sum(int(reserved) for _, reserved in results) == 2
    assert state.spent("a") == 6


def test_lock_timeout(tmp_path: Path) -> None:
    path = tmp_path / "state.db"
    state = SqliteState(path, timeout_s=0.03)
    with closing(sqlite3.connect(path, isolation_level=None, timeout=1)) as lock:
        lock.execute("BEGIN IMMEDIATE")
        start = time.monotonic()
        with pytest.raises(StateUnavailableError) as error:
            state.claim_nonce("nonce")
        assert time.monotonic() - start < 2
        assert isinstance(error.value.__cause__, sqlite3.OperationalError)
        assert state.fits([Hold("a", 1, 1)])
    assert state.claim_nonce("nonce")


def test_partial_insert_rolls_back(tmp_path: Path) -> None:
    path = tmp_path / "state.db"
    state = SqliteState(path)
    with closing(sqlite3.connect(path, isolation_level=None, timeout=1)) as db:
        db.execute(
            "CREATE TRIGGER reject_hold BEFORE INSERT ON holds "
            "WHEN NEW.key = 'b' BEGIN SELECT RAISE(ABORT, 'rejected'); END"
        )
    with pytest.raises(StateUnavailableError) as error:
        state.reserve([Hold("a", 1, 1), Hold("b", 1, 1)])
    assert isinstance(error.value.__cause__, sqlite3.IntegrityError)
    assert state.spent("a") == state.spent("b") == 0


def test_deleted_file_is_not_recreated(tmp_path: Path) -> None:
    path = tmp_path / "state.db"
    state = SqliteState(path)
    assert state.claim_nonce("nonce")
    path.unlink()
    with pytest.raises(StateUnavailableError) as error:
        state.claim_nonce("nonce")
    assert isinstance(error.value.__cause__, sqlite3.Error)
    with pytest.raises(StateUnavailableError):
        state.spent("a")
    assert not path.exists()


def test_corrupt_file(tmp_path: Path) -> None:
    path = tmp_path / "state.db"
    state = SqliteState(path)
    path.write_bytes(b"not a SQLite database")
    with pytest.raises(StateUnavailableError) as error:
        SqliteState(path)
    assert isinstance(error.value.__cause__, sqlite3.Error)
    with pytest.raises(StateUnavailableError):
        state.spent("a")


def test_parent_creation_error(tmp_path: Path) -> None:
    parent = tmp_path / "file"
    parent.touch()
    with pytest.raises(StateUnavailableError) as error:
        SqliteState(parent / "state.db")
    assert isinstance(error.value.__cause__, OSError)


def test_sqlite_read_only_error(
    tmp_path: Path, monkeypatch: pytest.MonkeyPatch
) -> None:
    path = tmp_path / "state.db"
    state = SqliteState(path)
    connect = sqlite3.connect

    def connect_read_only(
        database: str, *, uri: bool, isolation_level: None, timeout: float
    ) -> sqlite3.Connection:
        return connect(
            database.replace("?mode=rw", "?mode=ro"),
            uri=uri,
            isolation_level=isolation_level,
            timeout=timeout,
        )

    monkeypatch.setattr(sqlite3, "connect", connect_read_only)
    with pytest.raises(StateUnavailableError) as error:
        state.reserve([Hold("a", 1, 1)])
    assert isinstance(error.value.__cause__, sqlite3.OperationalError)


def test_transaction_settings(tmp_path: Path, monkeypatch: pytest.MonkeyPatch) -> None:
    connect = sqlite3.connect
    connections: list[sqlite3.Connection] = []
    statements: list[str] = []

    def observed_connect(
        database: str, *, uri: bool, isolation_level: None, timeout: float
    ) -> sqlite3.Connection:
        assert uri
        assert database.endswith("?mode=rwc" if not connections else "?mode=rw")
        assert isolation_level is None
        assert timeout == 0.25
        db = connect(
            database, uri=uri, isolation_level=isolation_level, timeout=timeout
        )
        connections.append(db)
        db.set_trace_callback(statements.append)
        return db

    monkeypatch.setattr(sqlite3, "connect", observed_connect)
    path = tmp_path / "state.db"
    state = SqliteState(path, timeout_s=0.25)
    assert state.claim_nonce("nonce")
    assert state.fits([Hold("a", 1, 1)])
    reservation = state.reserve([Hold("a", 1, 1)])
    assert reservation is not None
    assert state.spent("a") == 1
    assert state.release(reservation)
    assert len(connections) == 6
    assert statements.count("PRAGMA synchronous=FULL") == 6
    assert statements.count("BEGIN IMMEDIATE") == 4
    assert statements.count("BEGIN") == 2
    assert statements.count("COMMIT") == 6
    for db in connections:
        with pytest.raises(sqlite3.ProgrammingError, match="closed"):
            db.execute("SELECT 1")
    with closing(connect(path, timeout=1)) as db:
        assert db.execute("PRAGMA journal_mode").fetchone() == ("delete",)

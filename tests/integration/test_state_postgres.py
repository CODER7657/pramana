import json
import os
import traceback
from concurrent.futures import ThreadPoolExecutor
from threading import Barrier
from uuid import uuid4

import pytest
from fastapi.testclient import TestClient

from pramana.gateway.app import default_app
from pramana.gateway.clients import key_digest, new_key
from pramana.kernel.state import Hold, SqliteState, StateUnavailableError
from pramana.kernel.state_postgres import _WRITE_LOCK, PostgresState
from tests.integration.test_gateway_ap2 import order
from tests.unit.test_ap2_gate import AUD, CAP, User


@pytest.fixture
def postgres_dsn():
    dsn = os.environ.get("PRAMANA_TEST_POSTGRES")
    if not dsn:
        if os.environ.get("PRAMANA_REQUIRE_POSTGRES") == "1":
            pytest.fail("PRAMANA_TEST_POSTGRES must be set")
        pytest.skip("PRAMANA_TEST_POSTGRES is unset")

    import psycopg  # noqa: PLC0415
    from psycopg import sql  # noqa: PLC0415
    from psycopg.conninfo import conninfo_to_dict, make_conninfo  # noqa: PLC0415

    schema = f"pramana_test_{uuid4().hex}"
    options = conninfo_to_dict(dsn).get("options", "")
    scoped_dsn = make_conninfo(dsn, options=f"{options} -c search_path={schema}")
    with psycopg.connect(dsn, autocommit=True) as admin:
        admin.execute(sql.SQL("CREATE SCHEMA {}").format(sql.Identifier(schema)))
        try:
            yield scoped_dsn
        finally:
            admin.execute(
                sql.SQL("DROP SCHEMA {} CASCADE").format(sql.Identifier(schema))
            )


def _race(count, operation):
    barrier = Barrier(count, timeout=15)

    def run():
        barrier.wait()
        return operation()

    with ThreadPoolExecutor(max_workers=count) as pool:
        futures = [pool.submit(run) for _ in range(count)]
        return [future.result() for future in futures]


@pytest.mark.integration
def test_nonce_claimed_once(postgres_dsn):
    states = iter([PostgresState(postgres_dsn) for _ in range(8)])
    assert _race(8, lambda: next(states).claim_nonce("nonce")).count(True) == 1


@pytest.mark.integration
def test_concurrent_reservations_respect_budget(postgres_dsn):
    states = iter([PostgresState(postgres_dsn) for _ in range(8)])
    results = _race(8, lambda: next(states).reserve([Hold("budget", 3, 10)]))
    assert sum(result is not None for result in results) == 3
    assert PostgresState(postgres_dsn).spent("budget") == 9


@pytest.mark.integration
def test_multi_hold_is_all_or_nothing(postgres_dsn):
    state = PostgresState(postgres_dsn)
    assert state.reserve([Hold("full", 1, 1)]) is not None
    holds = [Hold("free", 2, 10), Hold("free", 3, 8), Hold("full", 1, 1)]
    assert state.fits(holds) is False
    assert state.reserve(holds) is None
    assert state.spent("free") == 0
    assert state.spent("full") == 1
    assert state.fits(holds[:2])
    assert state.reserve(holds[:2]) is not None
    assert state.spent("free") == 5


@pytest.mark.integration
def test_supplied_id_duplicate_and_release_once(postgres_dsn):
    state = PostgresState(postgres_dsn)
    holds = [Hold("one", 2, 2), Hold("two", 3, 3)]
    assert state.reserve(holds, reservation_id="caller-id") == "caller-id"
    with pytest.raises(StateUnavailableError, match="already exists"):
        state.reserve(holds, reservation_id="caller-id")
    assert [state.spent(key) for key in ("one", "two")] == [2, 3]
    assert state.release("caller-id") is True
    assert state.release("caller-id") is False
    assert [state.spent(key) for key in ("one", "two")] == [0, 0]


@pytest.mark.integration
def test_concurrent_initialization(postgres_dsn):
    first, second = _race(2, lambda: PostgresState(postgres_dsn))
    assert first.claim_nonce("shared")
    assert second.claim_nonce("shared") is False


@pytest.mark.integration
def test_persistence_across_instances(postgres_dsn):
    first = PostgresState(postgres_dsn)
    assert first.claim_nonce("persisted")
    reservation_id = first.reserve([Hold("budget", 2**53, 2**53)])
    assert reservation_id is not None
    second = PostgresState(postgres_dsn)
    assert second.claim_nonce("persisted") is False
    total = second.spent("budget")
    assert type(total) is int
    assert total == 2**53
    assert second.release(reservation_id)
    assert first.spent("budget") == 0


@pytest.mark.integration
def test_read_only_session_refuses(postgres_dsn):
    from psycopg.conninfo import conninfo_to_dict, make_conninfo  # noqa: PLC0415

    PostgresState(postgres_dsn)
    options = conninfo_to_dict(postgres_dsn)["options"]
    read_only_dsn = make_conninfo(
        postgres_dsn, options=f"{options} -c default_transaction_read_only=on"
    )
    with pytest.raises(StateUnavailableError):
        PostgresState(read_only_dsn)


@pytest.mark.integration
def test_write_lock_times_out(postgres_dsn):
    import psycopg  # noqa: PLC0415

    state = PostgresState(postgres_dsn, timeout_s=0.1)
    with psycopg.connect(postgres_dsn) as blocker:
        blocker.execute("SELECT pg_advisory_xact_lock(%s)", (_WRITE_LOCK,))
        with pytest.raises(StateUnavailableError):
            state.reserve([Hold("budget", 1, 1)])
        assert state.spent("budget") == 0
    assert state.reserve([Hold("budget", 1, 1)]) is not None


@pytest.mark.integration
def test_two_machines_share_one_budget_and_one_replay_record(
    postgres_dsn, tmp_path, monkeypatch
):
    """Two servers with nothing in common but the database, over HTTP."""
    from psycopg.conninfo import conninfo_to_dict  # noqa: PLC0415

    schema = conninfo_to_dict(postgres_dsn)["options"].rpartition("=")[2]
    address = os.environ["PRAMANA_TEST_POSTGRES"]
    key, user = new_key(), User()
    entry = {"name": "shop", "audience": AUD, "key_sha256": [key_digest(key)]}
    (tmp_path / "clients.json").write_text(json.dumps({"clients": [entry]}))
    public = user.issuer.export_public(as_dict=True) | {"kid": "bank"}
    (tmp_path / "issuers.json").write_text(json.dumps({"keys": [public]}))
    monkeypatch.setenv("PRAMANA_CLIENTS", str(tmp_path / "clients.json"))
    monkeypatch.setenv("PRAMANA_ISSUERS", str(tmp_path / "issuers.json"))
    monkeypatch.setenv(
        "PRAMANA_STATE", f"{address}?options=-csearch_path%3D{schema}"
    )
    machines = []
    for name in ("one", "two"):
        monkeypatch.setenv("PRAMANA_LEDGER", str(tmp_path / name / "ledger.jsonl"))
        machines.append(
            TestClient(default_app(), headers={"authorization": f"Bearer {key}"})
        )

    def ask(machine, body):
        return machines[machine].post("/v1/ap2/decide", json=body)

    first = order(user.pay(CAP // 2))
    held = ask(0, first)
    assert held.status_code == 200
    assert ask(1, first).json()["blocking"] == ["chain.nonce_fresh"]
    bodies = iter([order(user.pay(CAP // 2)) for _ in range(6)])
    turns = iter([0, 1] * 3)
    codes = _race(6, lambda: ask(next(turns), next(bodies)).status_code)
    assert sorted(codes) == [200] + [403] * 5
    cancel = {"reservation": held.json()["reservation"]}
    sent = machines[1].post("/v1/ap2/cancel", json=cancel)
    assert sent.json() == {"released": True}
    assert ask(0, order(user.pay(CAP // 2))).status_code == 200


def test_unreachable_server_redacts_credentials():
    secret = uuid4().hex
    dsn = f"host=127.0.0.1 port=1 dbname=pramana user=test password={secret}"
    with pytest.raises(StateUnavailableError) as caught:
        PostgresState(dsn, timeout_s=0.1)
    error = caught.value
    assert error.__cause__ is None
    for output in (str(error), repr(error), "".join(traceback.format_exception(error))):
        assert secret not in output
        assert dsn not in output


@pytest.mark.parametrize(
    ("method", "argument"),
    [
        ("claim_nonce", ""),
        ("claim_nonce", 123),
        ("spent", ""),
        ("spent", None),
        ("fits", []),
        ("fits", [Hold("", 1, 1)]),
        ("fits", [Hold("budget", True, 1)]),
        ("fits", [Hold("budget", 1, -1)]),
        ("reserve", [Hold("budget", 0, 1)]),
        ("reserve", [Hold("budget", 1, 2**53 + 1)]),
    ],
)
def test_invalid_inputs_match_sqlite(tmp_path, method, argument):
    sqlite = SqliteState(tmp_path / "state.db")
    postgres = PostgresState.__new__(PostgresState)
    with pytest.raises(ValueError) as sqlite_error:
        getattr(sqlite, method)(argument)
    with pytest.raises(ValueError) as postgres_error:
        getattr(postgres, method)(argument)
    assert str(postgres_error.value) == str(sqlite_error.value)


@pytest.mark.parametrize(
    ("method", "argument"),
    [
        ("claim_nonce", "bad\x00nonce"),
        ("spent", "bad\x00key"),
        ("fits", [Hold("bad\x00key", 1, 1)]),
        ("reserve", [Hold("bad\x00key", 1, 1)]),
    ],
)
def test_nul_text_is_rejected_before_connecting(method, argument):
    postgres = PostgresState.__new__(PostgresState)
    with pytest.raises(ValueError, match="NUL"):
        getattr(postgres, method)(argument)

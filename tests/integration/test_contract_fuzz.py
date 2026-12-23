"""Schema-driven contract test: no route may ever answer with a 5xx.

The OpenAPI schema is loaded from the app in-process (ASGI, no network, no
sockets) and Schemathesis generates requests from it. The only property
asserted is that the gate never fails *open or crashed*: any generated input
must produce a 2xx or 4xx, never an unhandled 5xx.

This generates inputs against this project's own in-memory app only; it is a
robustness check on the gate's own input handling.
"""

from __future__ import annotations

import tempfile
from pathlib import Path

import schemathesis
from hypothesis import HealthCheck, settings

from pramana.adapters.ap2_gate import Ap2Gate
from pramana.gateway.app import create_app
from pramana.kernel.gate import Kernel
from pramana.kernel.ledger.chain_log import EvidenceLedger, MemoryStore
from pramana.kernel.state import SqliteState
from pramana.kernel.verify.policy import builtin_policy
from tests.keys import registry
from tests.unit.test_ap2_gate import User

_CLIENTS, _HEADERS = registry(shop="https://shop.example")
_KERNEL = Kernel(builtin_policy(), ledger=EvidenceLedger(MemoryStore()))
_FOLDER = tempfile.TemporaryDirectory()
app = create_app(
    _KERNEL,
    clients=_CLIENTS,
    ap2=Ap2Gate(
        _KERNEL,
        state=SqliteState(Path(_FOLDER.name) / "state.sqlite"),
        trust=User().trust,
    ),
)
schema = schemathesis.openapi.from_asgi("/openapi.json", app)


def test_schema_exposes_routes() -> None:
    """Guard against a vacuous pass: the fuzz below must have routes to hit."""
    operations = list(schema.get_all_operations())
    assert len(operations) >= 5


@schema.parametrize()
@settings(
    max_examples=25,
    deadline=None,
    derandomize=True,
    suppress_health_check=list(HealthCheck),
)
def test_no_route_returns_5xx(case: schemathesis.Case) -> None:
    # The fuzzer invents an Authorization header of its own. Send the real one.
    kept = {k: v for k, v in case.headers.items() if k.lower() != "authorization"}
    case.headers = {**kept, **_HEADERS["shop"]}  # type: ignore[assignment]
    response = case.call()
    assert response.status_code != 401, "the fuzz must get past the login"
    assert response.status_code < 500, (
        f"{case.method} {case.path} -> {response.status_code}: {response.text[:200]}"
    )

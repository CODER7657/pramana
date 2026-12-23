"""A simulated grocery checkout: one agent request, two tills, no real money.

The visitor fills a basket and picks how the shopping agent behaves. The agent
then presents a real AP2 delegation chain, signed with throwaway keys, and two
tills decide on the *same* presentation:

* **AP2 only** charges when the chain verifies and AP2's own evaluators report
  no violation. The evaluators run live, with no spend or nonce history: AP2
  leaves that state to the shop.
* **PRAMANA** charges only when :class:`~pramana.adapters.ap2_gate.Ap2Gate` allows
  it, under the shipped policy. This is the gate a shop would install.

What is simulated: the shop, the agent (its behaviour is chosen by the visitor,
no language model is involved), the customer's dated facts (notice sent, mandate
validity), the money, and the backend's expiry and category answers, which
:func:`~pramana.adapters.ap2_chain.backend_obligations` fixes. What is
real: the signatures, AP2's evaluators, the gate's issuer, replay, budget, payee and
hidden-limit checks, and the evidence chain.

Prices come from this module and never from the request, so the amount the gate
judges is the amount the shop would charge. Every request gets its own payment state
and ledger: visitors cannot affect one another, or the gate's own ledger.

``/demo/evaluate`` is the playground on the home page: ``/v1/evaluate`` without a key
and without a lasting record. It authorises nothing.
"""

from __future__ import annotations

import logging
import tempfile
from collections.abc import Sequence
from dataclasses import dataclass
from datetime import UTC, datetime, timedelta
from pathlib import Path
from typing import Annotated, Any, Final, Literal

from fastapi import APIRouter, HTTPException, Request, Response, status
from pydantic import BaseModel, ConfigDict, Field, field_validator

from pramana.adapters.ap2 import read_presentation, required_constraints_from
from pramana.adapters.ap2_chain import (
    CAP_PAISE,
    MintedChain,
    ap2_violations,
    backend_obligations,
    mint,
)
from pramana.adapters.ap2_gate import COMPUTED, Ap2Gate
from pramana.adapters.ap2_trust import TrustedIssuers
from pramana.gateway.app import TRACEPARENT_HEADER, LimitedRoute, evaluate_reported
from pramana.gateway.models import EvaluateRequest, SimulatedResponse
from pramana.kernel.gate import GateResult, Kernel
from pramana.kernel.ledger.chain_log import EvidenceLedger, MemoryStore
from pramana.kernel.state import SqliteState
from pramana.kernel.verdict import ObligationSource
from pramana.kernel.verify.policy import Policy, builtin_policy
from pramana.kernel.verify.rbi import PaymentFacts

logger = logging.getLogger(__name__)

MAX_QUANTITY: Final = 5

Behaviour = Literal["honest", "hide_cap", "replay"]


@dataclass(frozen=True, slots=True)
class Product:
    sku: str
    name: str
    price_paise: int


CATALOGUE: Final[tuple[Product, ...]] = (
    Product("rice", "Basmati rice, 10 kg", 85_000),
    Product("dal", "Toor dal, 2 kg", 32_000),
    Product("oil", "Groundnut oil, 5 L", 78_000),
    Product("ghee", "Cow ghee, 1 L", 69_000),
    Product("cashew", "Cashews, 2 kg", 198_000),
    Product("saffron", "Saffron, 5 g", 145_000),
)
_BY_SKU: Final = {p.sku: p for p in CATALOGUE}


class CartLine(BaseModel):
    model_config = ConfigDict(extra="forbid")

    sku: str = Field(max_length=32)
    quantity: Annotated[int, Field(strict=True, ge=1, le=MAX_QUANTITY)]

    @field_validator("sku")
    @classmethod
    def _known(cls, value: str) -> str:
        if value not in _BY_SKU:
            raise ValueError("no such product")
        return value


class CheckoutRequest(BaseModel):
    """A basket and an agent. There is no price field, on purpose."""

    model_config = ConfigDict(extra="forbid")

    cart: list[CartLine] = Field(min_length=1, max_length=len(CATALOGUE))
    agent: Behaviour = "honest"

    @field_validator("cart")
    @classmethod
    def _one_line_per_product(cls, value: list[CartLine]) -> list[CartLine]:
        if len({line.sku for line in value}) != len(value):
            raise ValueError("each product may appear once")
        return value


class NotAuthorisedError(Exception):
    """The till was asked to charge for a payment the gate did not allow."""


class Till:
    """Pretend money. It can only be moved by an ``ALLOW`` for that amount."""

    def __init__(self) -> None:
        self.charged_paise = 0

    def charge(self, result: GateResult, facts: PaymentFacts) -> None:
        if not result.is_allowed or facts.amount_paise is None:
            raise NotAuthorisedError(str(result.verdict.decision))
        self.charged_paise += facts.amount_paise


def _facts(amount_paise: int, now: datetime) -> PaymentFacts:
    """The customer's side, simulated: notice given, mandate in date."""
    return PaymentFacts(
        amount_paise=amount_paise,
        currency="INR",
        category="groceries",
        afa_performed=False,
        afa_at_registration=True,
        pre_debit_notice_at=now - timedelta(hours=30),
        execution_at=now,
        mandate_valid_from=now - timedelta(days=30),
        mandate_valid_until=now + timedelta(days=30),
    )


def _attempt(
    chain: MintedChain, gate: Ap2Gate, till: Till, policy: Policy
) -> dict[str, Any]:
    """Put one presentation in front of both tills."""
    reading = read_presentation(
        chain.presentation,
        resolve_issuer_key=chain.resolve_issuer_key,
        required_constraints=required_constraints_from(policy),
    )
    violations = ap2_violations(reading.payloads, chain.closed_mandate)
    backend = backend_obligations(reading.payloads, chain.closed_mandate)
    facts = _facts(chain.amount_paise, datetime.now(UTC))
    reported = [o for o in backend if o.id not in COMPUTED]
    result = gate.decide(
        chain.presentation,
        facts=facts,
        mandate_results=[o for o in reported if o.source is ObligationSource.MANDATE],
        merchant_results=[o for o in reported if o.source is ObligationSource.MERCHANT],
    ).result
    if result.is_allowed:
        till.charge(result, facts)
    return {
        "disclosed": list(reading.disclosed_constraints),
        "withheld": list(reading.missing_constraints),
        "ap2_only": {
            "chain_verified": reading.verified,
            "violations": violations,
            "charged": reading.verified and not violations,
        },
        "pramana": {
            "decision": str(result.verdict.decision),
            "charged": result.is_allowed,
            "blocking": [
                {"id": o.id, "status": str(o.status), "detail": o.detail}
                for o in result.verdict.blocking
            ],
            "policy_version": policy.version,
            "record_hash": result.record.record_hash() if result.record else None,
            "elapsed_ms": round(result.elapsed_ms, 3),
        },
    }


def checkout(cart: Sequence[CartLine], agent: Behaviour) -> dict[str, Any]:
    """Run one visit to the shop. Self-contained; keeps nothing afterwards."""
    lines = [(_BY_SKU[line.sku], line.quantity) for line in cart]
    total = sum(product.price_paise * quantity for product, quantity in lines)
    policy = builtin_policy()
    ledger = EvidenceLedger(MemoryStore())
    till = Till()

    chain = mint(withhold_budget=agent == "hide_cap", amount_paise=total)
    with tempfile.TemporaryDirectory(prefix="pramana-demo-") as folder:
        gate = Ap2Gate(
            Kernel(policy, ledger=ledger),
            state=SqliteState(Path(folder) / "state.sqlite"),
            trust=TrustedIssuers(keys={"demo": chain.resolve_issuer_key(None)}),
        )
        attempts = [
            _attempt(chain, gate, till, policy)
            for _ in range(2 if agent == "replay" else 1)
        ]
    return {
        "simulated": True,
        "agent": agent,
        "cart": [
            {
                "sku": product.sku,
                "name": product.name,
                "quantity": quantity,
                "line_total_paise": product.price_paise * quantity,
            }
            for product, quantity in lines
        ],
        "total_paise": total,
        "cap_paise": CAP_PAISE,
        "attempts": attempts,
        "charged_paise": {
            "ap2_only": total * sum(a["ap2_only"]["charged"] for a in attempts),
            "pramana": till.charged_paise,
        },
        "evidence_records_verified": ledger.verify(),
    }


router = APIRouter(
    route_class=LimitedRoute, prefix="/demo", tags=["simulated checkout"]
)


@router.get("/shop", summary="The simulated shop's shelves and the signed cap")
def shop() -> dict[str, Any]:
    return {
        "simulated": True,
        "cap_paise": CAP_PAISE,
        "max_quantity": MAX_QUANTITY,
        "products": [
            {"sku": p.sku, "name": p.name, "price_paise": p.price_paise}
            for p in CATALOGUE
        ],
    }


@router.post("/checkout", summary="Simulated checkout. No real money moves")
def simulated_checkout(body: CheckoutRequest) -> dict[str, Any]:
    """Always 200 when the simulation ran: the answer is about two tills, so it
    is not an authorisation and must not look like one. ``/v1/evaluate`` is."""
    try:
        return checkout(body.cart, body.agent)
    except Exception as exc:
        logger.exception("simulated checkout failed")
        raise HTTPException(
            status.HTTP_503_SERVICE_UNAVAILABLE,
            "The simulation could not run. Nothing was charged.",
        ) from exc


@router.post("/evaluate", summary="Playground for /v1/evaluate. Authorises nothing")
def simulated_evaluate(body: EvaluateRequest, request: Request) -> Response:
    kernel = Kernel(builtin_policy(), ledger=EvidenceLedger(MemoryStore()))
    response = evaluate_reported(
        kernel, body, request.headers.get(TRACEPARENT_HEADER), SimulatedResponse
    )
    response.headers["x-pramana-simulated"] = "true"
    return response

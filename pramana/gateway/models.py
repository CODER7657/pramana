"""Wire types for the HTTP gate.

These are the *edge*. They parse and validate what arrives on the network and
convert it into a :class:`~pramana.kernel.gate.PaymentRequest`. The kernel never
sees a Pydantic model and never parses a wire format, so a protocol change
touches this file and nothing else.

Amounts are in **paise** on the wire, matching AP2's ``Amount.amount``. The
field is named ``amount_paise`` rather than ``amount`` on purpose: the unit
ambiguity between AP2's own ``Budget.max`` and ``AmountRange.max`` is the second
finding we reported, and a field called ``amount`` invites exactly that mistake.
"""

from __future__ import annotations

from datetime import datetime
from typing import Annotated, Any, Literal, Self

import rfc8785
from pydantic import (
    AfterValidator,
    AwareDatetime,
    BaseModel,
    ConfigDict,
    Field,
    field_validator,
    model_validator,
)

from pramana.adapters.ap2_gate import COMPUTED, Ap2Decision
from pramana.kernel.gate import GateResult
from pramana.kernel.verdict import Obligation, ObligationSource, ObligationStatus

MAX_TOKEN_CHARS = 65_536
"""Far above a real AP2 chain, which is a few thousand characters."""

MAX_DEPTH = 16


def _recordable(value: Any) -> Any:
    """Refuse a value the evidence record cannot hold, before anything is decided.

    Found later, it is a 500, and the payment's nonce is already used.
    """
    level = [value]
    for _ in range(MAX_DEPTH):
        level = [
            child
            for item in level
            if isinstance(item, dict | list)
            for child in (item.values() if isinstance(item, dict) else item)
        ]
        if not level:
            break
    else:
        raise ValueError(f"nested more than {MAX_DEPTH} deep")
    try:
        rfc8785.dumps(value)
    except (rfc8785.CanonicalizationError, UnicodeError):
        raise ValueError("not a value RFC 8785 can represent") from None
    return value


WireValue = Annotated[Any, AfterValidator(_recordable)]
"""Free-form JSON from a caller."""

WireObject = Annotated[dict[str, Any], AfterValidator(_recordable)]

Reservation = Annotated[str, Field(pattern=r"^[0-9a-f]{32}$")]

Sha256Hex = Annotated[str, Field(pattern=r"^[0-9a-f]{64}$")]


class ObligationIn(BaseModel):
    """A check the caller performed at the protocol or mandate layer.

    The caller reports what it evaluated. It reports the *result of an
    obligation*, which is a meaningful trust assumption and is stated plainly
    in the README: protocol- and mandate-layer results are supplied by the
    merchant's own backend, not computed here.

    What a caller cannot do is assert a decision. ``status`` is enum-bound, and
    ``NOT_APPLICABLE`` cannot produce an ALLOW on its own because the kernel
    requires a policy-declared obligation to be SATISFIED.
    """

    model_config = ConfigDict(extra="forbid")

    id: str = Field(min_length=1, max_length=128)
    status: ObligationStatus
    source: ObligationSource
    detail: str = Field(min_length=1, max_length=1024)
    observed: WireValue = None
    expected: WireValue = None

    @field_validator("source")
    @classmethod
    def _reject_advisory(cls, value: ObligationSource) -> ObligationSource:
        """A caller may not submit a risk or regulatory obligation.

        Regulatory obligations carry a citation that only the kernel's policy
        can supply; the wire model has no citation field, so accepting one made
        ``Obligation`` raise ``ValueError`` -- a 500 found by contract fuzzing.

        Advisory signals come from configured adapters inside the kernel, where
        the one-way property is enforced (ADR-0005). Accepting one over the wire
        would let a caller hand us a `risk.*` obligation of its own choosing.
        """
        if value is ObligationSource.REGULATORY:
            raise ValueError(
                "source 'regulatory' is not accepted over the wire; regulatory "
                "obligations are evaluated by the kernel from the supplied facts"
            )
        if value is ObligationSource.RISK:
            raise ValueError(
                "source 'risk' is not accepted over the wire; advisory signals "
                "are produced by configured adapters, not supplied by callers"
            )
        return value

    def to_obligation(self) -> Obligation:
        return Obligation(
            id=self.id,
            status=self.status,
            source=self.source,
            detail=self.detail,
            observed=self.observed,
            expected=self.expected,
        )


class FactsIn(BaseModel):
    """Regulatory facts. Every field optional -- absence means *unknown*.

    Omitting a field is not a way to skip a check. An unknown fact yields
    ``INDETERMINATE``, which rejects.
    """

    model_config = ConfigDict(extra="forbid")

    # Upper bound is the largest integer RFC 8785 (JCS) can canonicalise; a
    # larger one made the verdict hash raise and the gate answer 500.
    amount_paise: int | None = Field(default=None, ge=0, le=2**53 - 1)
    currency: str | None = Field(default=None, min_length=3, max_length=3)
    category: str | None = Field(default=None, max_length=64)
    afa_performed: bool | None = None
    afa_at_registration: bool | None = None
    pre_debit_notice_at: datetime | None = None
    execution_at: datetime | None = None
    mandate_valid_from: datetime | None = None
    mandate_valid_until: datetime | None = None

    @field_validator(
        "pre_debit_notice_at",
        "execution_at",
        "mandate_valid_from",
        "mandate_valid_until",
    )
    @classmethod
    def _require_tz(cls, value: datetime | None) -> datetime | None:
        if value is not None and value.tzinfo is None:
            raise ValueError(
                "timestamps must be timezone-aware; a naive timestamp is "
                "ambiguous in an audit record"
            )
        return value


class EvaluateRequest(BaseModel):
    """One authorisation decision."""

    model_config = ConfigDict(extra="forbid")

    mandate_ref: Sha256Hex = Field(
        description="sha256 of the closed mandate JWT -- the AP2 receipt anchor"
    )
    facts: FactsIn = Field(default_factory=FactsIn)
    protocol_obligations: list[ObligationIn] = Field(default_factory=list)
    mandate_obligations: list[ObligationIn] = Field(default_factory=list)
    merchant_obligations: list[ObligationIn] = Field(default_factory=list)
    risk_context: WireObject = Field(default_factory=dict)

    @model_validator(mode="after")
    def _no_duplicate_ids(self) -> EvaluateRequest:
        """Duplicate obligation ids are a malformed request, not a decision.

        The kernel refuses to build a verdict from them, correctly. Catching it
        here makes it a 400 rather than a 500 on an unauthenticated endpoint.
        """
        seen: set[str] = set()
        duplicates: set[str] = set()
        for group in (
            self.protocol_obligations,
            self.mandate_obligations,
            self.merchant_obligations,
        ):
            for o in group:
                if o.id in seen:
                    duplicates.add(o.id)
                seen.add(o.id)
        if duplicates:
            raise ValueError(
                f"duplicate obligation ids across the request: "
                f"{sorted(duplicates)}"
            )
        return self


class Ap2FactsIn(BaseModel):
    """The facts AP2 does not carry.

    Amount and currency are missing on purpose. They come from the signed payment,
    and accepting a second copy would invite the caller to believe it was used.
    """

    model_config = ConfigDict(extra="forbid")

    category: str | None = Field(default=None, max_length=64)
    afa_performed: bool | None = None
    afa_at_registration: bool | None = None
    pre_debit_notice_at: AwareDatetime | None = None
    execution_at: AwareDatetime | None = None
    mandate_valid_from: AwareDatetime | None = None
    mandate_valid_until: AwareDatetime | None = None


class Ap2DecideRequest(BaseModel):
    """One signed AP2 presentation. The audience is the client's own, set in config."""

    model_config = ConfigDict(extra="forbid")

    token: str = Field(min_length=1, max_length=MAX_TOKEN_CHARS)
    nonce: str = Field(
        min_length=1,
        max_length=256,
        description="The nonce your shop gave the agent for this payment",
    )
    reservation: Reservation | None = Field(
        default=None,
        description=(
            "Optional. 32 random hex digits, new for every request. If the answer "
            "never arrives, cancel with it"
        ),
    )
    facts: Ap2FactsIn = Field(default_factory=Ap2FactsIn)
    mandate_obligations: list[ObligationIn] = Field(default_factory=list, max_length=64)
    merchant_obligations: list[ObligationIn] = Field(
        default_factory=list, max_length=64
    )
    risk_context: WireObject = Field(default_factory=dict)

    @model_validator(mode="after")
    def _only_what_the_gate_cannot_see(self) -> Ap2DecideRequest:
        groups = (
            (self.mandate_obligations, ObligationSource.MANDATE),
            (self.merchant_obligations, ObligationSource.MERCHANT),
        )
        seen: set[str] = set()
        for group, source in groups:
            for o in group:
                if o.id in COMPUTED:
                    raise ValueError(f"{o.id} is worked out by the gate, not reported")
                if o.source is not source:
                    raise ValueError(f"{o.id} must have source {source.value!r} here")
                if o.id in seen:
                    raise ValueError(f"duplicate obligation id: {o.id}")
                seen.add(o.id)
        return self


class Ap2CancelRequest(BaseModel):
    model_config = ConfigDict(extra="forbid")

    reservation: Reservation


class Ap2CancelResponse(BaseModel):
    """``released`` is false when the hold was already gone or never existed."""

    released: bool


class ObligationOut(BaseModel):
    id: str
    status: str
    source: str
    detail: str
    observed: Any = None
    expected: Any = None
    citation: dict[str, Any] | None = None


class EvaluateResponse(BaseModel):
    """The verdict, plus everything needed to explain and re-verify it.

    ``decision`` is authoritative. The HTTP status also encodes it -- 200 for
    allow, 403 for reject -- specifically so that an integrator who checks only
    the status code fails **closed**. See the note in ``gateway.app``.
    """

    decision: Literal["allow", "reject"]
    policy_version: str
    coverage: float
    trace_id: str
    mandate_ref: str
    evaluated_at: str
    verdict_hash: str
    obligations: list[ObligationOut]
    blocking: list[str]
    ledger_sequence: int | None = None
    record_hash: str | None = None
    elapsed_ms: float

    @classmethod
    def from_result(cls, result: GateResult) -> Self:
        verdict = result.verdict
        payload = verdict.to_dict()
        return cls(
            decision=str(verdict.decision),  # type: ignore[arg-type]
            policy_version=verdict.policy_version,
            coverage=round(verdict.coverage, 4),
            trace_id=verdict.trace_id,
            mandate_ref=verdict.mandate_ref,
            evaluated_at=str(payload["evaluated_at"]),
            verdict_hash=verdict.content_hash(),
            obligations=[
                ObligationOut(**o)  # type: ignore[arg-type]
                for o in payload["obligations"]  # type: ignore[union-attr]
            ],
            blocking=[o.id for o in verdict.blocking],
            ledger_sequence=result.record.sequence if result.record else None,
            record_hash=result.record.record_hash() if result.record else None,
            elapsed_ms=round(result.elapsed_ms, 3),
        )


class SimulatedResponse(EvaluateResponse):
    """The playground's answer. The body itself says it authorises nothing."""

    simulated: Literal[True] = True


class Ap2PaymentOut(BaseModel):
    """What the agent signed. Pay exactly this."""

    transaction_id: str
    amount_paise: int
    currency: str
    payee: dict[str, Any]


class Ap2DecideResponse(EvaluateResponse):
    payment: Ap2PaymentOut | None = Field(
        default=None, description="Only present when the payment is allowed"
    )
    reservation: str | None = Field(
        default=None, description="Send to /v1/ap2/cancel if you do not pay"
    )

    @classmethod
    def from_decision(cls, decision: Ap2Decision) -> Ap2DecideResponse:
        base = EvaluateResponse.from_result(decision.result).model_dump()
        if not decision.is_allowed or decision.payment is None:
            # A refused payment is not echoed, so nothing here can be paid by mistake.
            return cls(**base)
        signed = decision.payment
        return cls(
            **base,
            payment=Ap2PaymentOut(
                transaction_id=signed.transaction_id,
                amount_paise=signed.payment_amount.amount,
                currency=signed.payment_amount.currency,
                payee=signed.payee.model_dump(mode="json", exclude_none=True),
            ),
            reservation=decision.reservation,
        )


class ErrorResponse(BaseModel):
    """A failure to evaluate. Never carries a decision.

    A malformed request has no verdict, so the response deliberately has no
    ``decision`` field at all -- there is nothing for a careless integrator to
    misread as an allow.
    """

    error: str
    detail: str
    trace_id: str | None = None


class HealthResponse(BaseModel):
    status: Literal["ok"]
    version: str
    policy_version: str
    declared_obligations: int
    ledger_records: int | None = None
    risk_adapters: list[str]

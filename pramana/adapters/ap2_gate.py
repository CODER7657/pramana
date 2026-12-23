"""One AP2 payment, decided on what was signed instead of what the caller says.

``Kernel.evaluate`` requires a result for every obligation but believes whoever
reports it. For AP2 that left the merchant to spot a replay, keep a running total,
compare payees and choose a safe key provider, and a mistake in any of them let a
payment through. :class:`Ap2Gate` works those out itself:

* **issuer** -- only keys and roots in :class:`TrustedIssuers`
* **replay** -- each nonce once, for every gate that shares the payment state
* **budget** -- the amount is held against the signed cap in the same step that
  checks it, so two payments cannot both read the old total
* **payee** -- must equal an entry the user signed, field for field. AP2 compares
  ``id`` alone, which lets the destination change
* **hidden limits** -- a signed mandate keeps a digest of everything left out of it,
  so a limit the agent does not show is noticed whatever it was
* **every other signed limit** -- refused unless the caller says it checks it

The amount and the payee come from the signed payment, never from the caller. Pay
exactly what :attr:`Ap2Decision.payment` says.

What it does not do. Gates on different machines share payment state only through
:class:`~pramana.kernel.state_postgres.PostgresState`, not through a file. It
cannot see where money really goes, only the payee AP2 describes. The caller still
answers for ``mandate.not_expired`` and the merchant's own rules.
"""

from __future__ import annotations

import hashlib
import json
import logging
from collections.abc import Collection, Mapping, Sequence
from dataclasses import dataclass, replace
from decimal import Decimal, InvalidOperation
from typing import Any, Final
from uuid import uuid4

from jwcrypto.common import base64url_decode, base64url_encode

from pramana.adapters.ap2 import (
    CHAIN_VERIFIED,
    DISCLOSURES_PINNED,
    Presentation,
    read_presentation,
    required_constraints_from,
)
from pramana.adapters.ap2_trust import TrustedIssuers
from pramana.kernel.gate import GateResult, Kernel, PaymentRequest
from pramana.kernel.state import Hold, PaymentState, StateUnavailableError
from pramana.kernel.verdict import Obligation, ObligationSource, ObligationStatus
from pramana.kernel.verify.rbi import PaymentFacts

logger = logging.getLogger(__name__)

NONCE_FRESH: Final = "chain.nonce_fresh"
BUDGET: Final = "mandate.budget"
PAYEE: Final = "mandate.payee_in_scope"
COMPUTED: Final = (CHAIN_VERIFIED, DISCLOSURES_PINNED, NONCE_FRESH, BUDGET, PAYEE)
"""What this gate answers. The policy must ask for all of it."""

CHECKED_CONSTRAINTS: Final = frozenset({"payment.budget", "payment.allowed_payees"})

_CURRENCY: Final = "INR"
_PAISE_PER_RUPEE: Final = 100
_MAX_PAISE: Final = 2**53

_OK: Final = ObligationStatus.SATISFIED
_BAD: Final = ObligationStatus.VIOLATED
_UNKNOWN: Final = ObligationStatus.INDETERMINATE


@dataclass(frozen=True, slots=True)
class Ap2Decision:
    """The verdict, and the signed payment it is about."""

    result: GateResult
    payment: Any | None
    """The verified ``PaymentMandate``, or ``None`` if there was none to read."""

    reservation: str | None
    """The hold on the budget, kept only when the payment is allowed."""

    audience: str
    """Whose payment this is. Only the same audience can cancel it."""

    @property
    def is_allowed(self) -> bool:
        return self.result.is_allowed


@dataclass(frozen=True, slots=True)
class _Signed:
    """A verified chain, read into AP2's own types."""

    opened: tuple[Any, ...]
    """Every open mandate, the user's first."""

    keys: tuple[str, ...]
    """One stable name per open mandate, to keep its running total under."""

    payment: Any

    hides_a_limit: bool


class Ap2Gate:
    """Checks one AP2 presentation at a time. Safe to share between threads."""

    def __init__(
        self,
        kernel: Kernel,
        *,
        state: PaymentState,
        trust: TrustedIssuers,
        caller_checks: Collection[str] = (),
    ) -> None:
        """``caller_checks`` names constraint types the caller enforces itself.

        Naming one here is a promise. A signed limit nobody checks is refused.
        """
        if not isinstance(trust, TrustedIssuers):
            raise TypeError("trust must be a TrustedIssuers, not a bare function")
        missing = sorted(set(COMPUTED) - set(kernel.policy.declared_ids))
        if missing:
            raise ValueError(f"the policy does not require {', '.join(missing)}")
        self._kernel = kernel
        self._state = state
        self._trust = trust
        self._understood = CHECKED_CONSTRAINTS | frozenset(caller_checks)

    def decide(
        self,
        presentation: Presentation,
        *,
        facts: PaymentFacts,
        mandate_results: Sequence[Obligation] = (),
        merchant_results: Sequence[Obligation] = (),
        risk_context: Mapping[str, Any] | None = None,
        traceparent: str | None = None,
        reservation: str | None = None,
    ) -> Ap2Decision:
        """Decide one payment. The amount in ``facts`` is replaced by the signed one.

        ``reservation`` names the hold in advance, so that a caller who never gets
        the answer can still cancel. Make a new random one for every call: a refused
        repeat must not be able to cancel the payment it repeats.
        """
        audience = presentation.expected_aud
        reservation = reservation or uuid4().hex
        hold_id = _owned(reservation, audience)
        reading = read_presentation(
            presentation,
            resolve_issuer_key=self._trust,
            required_constraints=required_constraints_from(self._kernel.policy),
        )
        chain, pinned = reading.obligations
        signed: _Signed | None = None
        if reading.verified:
            try:
                signed = _read_signed(presentation.token, reading.payloads)
            except Exception as exc:
                # Signed, but not something we can judge. Broad because the text
                # comes from the agent, and nothing it sends may crash a decision.
                logger.warning("unreadable AP2 mandate: %s", exc)
                chain = _said(
                    CHAIN_VERIFIED,
                    _UNKNOWN,
                    f"The signatures are valid, but the chain is not one payment "
                    f"under readable mandates: {type(exc).__name__}.",
                )

        if signed is None:
            nonce, payee, holds = (
                _said(NONCE_FRESH, _UNKNOWN, "Not checked: no payment to read."),
                _said(PAYEE, _UNKNOWN, "Not checked: no payment to read.",
                      ObligationSource.MANDATE),
                None,
            )
            budget = _said(BUDGET, _UNKNOWN, "Not checked: no payment to read.",
                           ObligationSource.MANDATE)
        else:
            amount = signed.payment.payment_amount
            facts = replace(
                facts, amount_paise=amount.amount, currency=amount.currency
            )
            if not pinned.status.is_blocking:
                pinned = self._other_limits(signed) or pinned
            nonce = self._claim(presentation)
            payee = _payee(signed)
            budget, holds = _budget(signed)

        held = False
        if holds is not None:
            others = (chain, pinned, nonce, payee, *mandate_results, *merchant_results)
            refused = any(o.status.is_blocking for o in others)
            budget, held = self._hold(
                holds, budget, hold_id=None if refused else hold_id
            )

        result = self._kernel.evaluate(
            PaymentRequest(
                mandate_ref=_receipt_reference(presentation.token),
                facts=facts,
                protocol_results=(chain, pinned, nonce),
                mandate_results=(budget, payee, *mandate_results),
                merchant_results=tuple(merchant_results),
                risk_context=dict(risk_context or {}),
                traceparent=traceparent,
            )
        )
        if held and not result.is_allowed:
            self._give_back(hold_id)
            held = False
        return Ap2Decision(
            result,
            signed.payment if signed else None,
            reservation if held else None,
            audience,
        )

    def cancel(self, decision: Ap2Decision) -> bool:
        """Give the money back to the budget when an allowed payment was not made.

        Never call it for a payment that may have gone out: the agent could then
        spend the same money again. True if this call released the hold. The nonce
        stays used, so trying again needs a new presentation.
        """
        if decision.reservation is None:
            return False
        return self.release(decision.reservation, decision.audience)

    def release(self, reservation: str, audience: str) -> bool:
        """:meth:`cancel` for a caller that kept only the reservation id.

        False if this audience has no such hold, whoever else may have one.
        """
        return self._state.release(_owned(reservation, audience))

    # -- the checks --------------------------------------------------------

    def _claim(self, presentation: Presentation) -> Obligation:
        nonce = presentation.expected_nonce
        if not nonce:
            return _said(NONCE_FRESH, _UNKNOWN, "The presentation carried no nonce.")
        # Two audiences may pick the same nonce without either being a replay.
        name = _digest(f"{_digest(presentation.expected_aud)}:{nonce}")
        try:
            fresh = self._state.claim_nonce(name)
        except StateUnavailableError as exc:
            logger.warning("nonce store unavailable: %s", exc)
            return _said(NONCE_FRESH, _UNKNOWN, "The replay store did not answer.")
        if fresh:
            return _said(NONCE_FRESH, _OK, "This nonce was not used before.")
        return _said(
            NONCE_FRESH, _BAD, "This presentation was already used. It is a replay."
        )

    def _hold(
        self, holds: tuple[Hold, ...], budget: Obligation, *, hold_id: str | None
    ) -> tuple[Obligation, bool]:
        """Check the cap and take the money in one step.

        A payment that is refused anyway has no ``hold_id`` and only looks, so it
        cannot tie up a budget.
        """
        try:
            if hold_id is None:
                fits = self._state.fits(holds)
            else:
                fits = self._state.reserve(holds, reservation_id=hold_id) is not None
        except StateUnavailableError as exc:
            logger.warning("budget store unavailable: %s", exc)
            detail = "The store of past spending did not answer."
            return _said(BUDGET, _UNKNOWN, detail, ObligationSource.MANDATE), False
        if fits:
            return budget, hold_id is not None
        return (
            _said(
                BUDGET,
                _BAD,
                "This payment and what was already spent exceed the signed cap.",
                ObligationSource.MANDATE,
            ),
            False,
        )

    def _give_back(self, reservation: str) -> None:
        try:
            self._state.release(reservation)
        except StateUnavailableError:
            # The money stays held, which can only refuse too much.
            logger.exception("could not release budget hold %s", reservation)

    def _other_limits(self, signed: _Signed) -> Obligation | None:
        """Signed limits this gate does not enforce, and choices the user pre-made."""
        if signed.hides_a_limit:
            return _said(
                DISCLOSURES_PINNED,
                _BAD,
                "Part of a signed mandate was left out of this presentation. What "
                "it says is unknown, so it cannot be assumed to allow this payment.",
            )
        unchecked = sorted(
            {
                c.type
                for mandate in signed.opened
                for c in mandate.constraints
                if c.type not in self._understood
            }
        )
        if unchecked:
            return _said(
                DISCLOSURES_PINNED,
                _UNKNOWN,
                f"The user signed limits that nobody here checks: "
                f"{', '.join(unchecked)}.",
            )
        changed = sorted(
            {
                name
                for mandate in signed.opened
                for name in (
                    "payment_amount", "payment_instrument", "pisp", "execution_date"
                )
                if getattr(mandate, name) not in (None, getattr(signed.payment, name))
            }
        )
        if changed:
            return _said(
                DISCLOSURES_PINNED,
                _BAD,
                f"The payment differs from what the user fixed: {', '.join(changed)}.",
            )
        return None


def _read_signed(token: str, payloads: Sequence[Any]) -> _Signed:
    from ap2.sdk.generated.open_payment_mandate import (  # noqa: PLC0415
        OpenPaymentMandate,
    )
    from ap2.sdk.generated.payment_mandate import PaymentMandate  # noqa: PLC0415

    hops = token.split("~~")
    # AP2 lets the last hop carry several payments, and lists them all. Judging one
    # of them would leave the others unjudged.
    if len(hops) < 2 or len(payloads) != len(hops):  # noqa: PLR2004
        raise ValueError(f"{len(hops)} hops carry {len(payloads)} payloads")
    payment = PaymentMandate.model_validate(payloads[-1])
    if payment.payment_amount.amount <= 0:
        raise ValueError("the amount must be more than zero")
    return _Signed(
        opened=tuple(OpenPaymentMandate.model_validate(p) for p in payloads[:-1]),
        keys=tuple(_mandate_key(hop) for hop in hops[:-1]),
        payment=payment,
        hides_a_limit=any(_leaves_something_out(hop) for hop in hops[:-1]),
    )


def _leaves_something_out(hop: str) -> bool:
    """Whether a signed mandate holds a digest with no disclosure to match it.

    One thing may be left out: entries of an ``allowed`` list, because a shorter list
    only allows less. A decoy digest looks exactly like a hidden limit and is refused
    too. AP2 does not create them.
    """
    from ap2.sdk.sdjwt import common  # noqa: PLC0415

    token = common.parse_token(hop.removesuffix("~") + "~")
    shown = {
        common.compute_disclosure_digest(d, token.sd_alg): json.loads(
            common.b64url_decode(d)
        )
        for d in token.disclosures
    }
    if any(isinstance(m, str) for m in token.payload.get("delegate_payload", ())):
        raise ValueError("a mandate embedded as text cannot be checked for gaps")
    return _has_gap(token.payload, shown)


def _has_gap(node: Any, shown: dict[str, Any], *, may_shrink: bool = False) -> bool:
    """``shown`` loses each disclosure as it is used, so a loop cannot form."""
    if isinstance(node, dict):
        fields = [(k, v) for k, v in node.items() if k != "_sd"]
        for digest in node.get("_sd", ()):
            if digest not in shown:
                return True
            _, name, value = shown.pop(digest)
            fields.append((name, value))
        return any(_has_gap(v, shown, may_shrink=k == "allowed") for k, v in fields)
    if isinstance(node, list):
        for item in node:
            entry = item
            if isinstance(item, dict) and "..." in item:
                if item["..."] not in shown:
                    if may_shrink:
                        continue
                    return True
                entry = shown.pop(item["..."])[-1]
            if _has_gap(entry, shown):
                return True
    return False


def _mandate_key(hop: str) -> str:
    """Name a mandate by the bytes that were signed, not by the text that arrived.

    Anything the agent can rewrite would let it start again from zero: base64 has
    several spellings for the same bytes, an ECDSA signature has a second valid form,
    and the agent chooses which disclosures to send. None of them is in the name.
    """
    header, payload, _signature = hop.split("~", 1)[0].split(".")
    signed = (base64url_encode(base64url_decode(part)) for part in (header, payload))
    return _digest(".".join(signed))


def _payee(signed: _Signed) -> Obligation:
    payee = signed.payment.payee
    listed = False
    for mandate in signed.opened:
        if mandate.payee is not None and mandate.payee != payee:
            return _payee_refused()
        for constraint in mandate.constraints:
            if constraint.type == "payment.allowed_payees":
                listed = True
                if payee not in constraint.allowed:
                    return _payee_refused()
    if not listed:
        return _said(PAYEE, _UNKNOWN, "No signed list of payees was presented.",
                     ObligationSource.MANDATE)
    return _said(PAYEE, _OK, "The payee is exactly one the user signed.",
                 ObligationSource.MANDATE)


def _payee_refused() -> Obligation:
    return _said(
        PAYEE,
        _BAD,
        "The payee is not one the user signed. Id, name and website must all match.",
        ObligationSource.MANDATE,
    )


def _budget(signed: _Signed) -> tuple[Obligation, tuple[Hold, ...] | None]:
    """What to hold, or why nothing can be. The tightest cap of a mandate wins."""

    def _no(status: ObligationStatus, detail: str) -> tuple[Obligation, None]:
        return _said(BUDGET, status, detail, ObligationSource.MANDATE), None

    amount = signed.payment.payment_amount
    holds = []
    for key, mandate in zip(signed.keys, signed.opened, strict=True):
        budgets = [c for c in mandate.constraints if c.type == "payment.budget"]
        if any(c.currency != amount.currency for c in budgets):
            return _no(_BAD, "The payment and the signed cap differ in currency.")
        if budgets and amount.currency != _CURRENCY:
            return _no(_UNKNOWN, "Only caps in INR can be checked.")
        caps = [_cap_paise(c.max) for c in budgets]
        if any(cap is None for cap in caps):
            return _no(_UNKNOWN, "The signed cap is not a usable amount.")
        if caps:
            cap = min(c for c in caps if c is not None)
            if amount.amount > cap:
                return _no(_BAD, "This payment alone exceeds the signed cap.")
            holds.append(Hold(key=key, amount=amount.amount, cap=cap))
    if not holds:
        return _no(_UNKNOWN, "No signed cap was presented.")
    return (
        _said(BUDGET, _OK, "This payment and past spending fit the signed cap.",
              ObligationSource.MANDATE),
        tuple(holds),
    )


def _cap_paise(rupees: float) -> int | None:
    """AP2 writes a cap in rupees as a float. Read it as the decimal that was meant."""
    try:
        paise = Decimal(str(rupees)) * _PAISE_PER_RUPEE
    except InvalidOperation:  # pragma: no cover - str(float) is always readable
        return None
    if not paise.is_finite() or paise < 0:
        return None
    return min(int(paise), _MAX_PAISE)


def _receipt_reference(token: str) -> str:
    """SHA-256 of the closed mandate's JWT: AP2's own stable receipt reference."""
    return _digest(token.rsplit("~~", 1)[-1].split("~", 1)[0])


def _owned(reservation: str, audience: str) -> str:
    """How a hold is stored, so that one audience cannot name another's."""
    return _digest(f"{_digest(audience)}:{reservation}")


def _digest(text: str) -> str:
    return hashlib.sha256(text.encode("utf-8", "surrogatepass")).hexdigest()


def _said(
    ident: str,
    status: ObligationStatus,
    detail: str,
    source: ObligationSource = ObligationSource.PROTOCOL,
) -> Obligation:
    return Obligation(id=ident, status=status, source=source, detail=detail)

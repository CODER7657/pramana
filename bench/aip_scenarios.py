"""Our recreations of the 14 attack scenarios described by AIP-Bench.

**This is not AIP-Bench.** Louck (arXiv:2607.21824) published 14 scenario
descriptions under CC-BY-4.0 and withheld the exploit code and code locations.
What follows is our own classification of those descriptions, our own short
summaries, and our own code. Nothing here is comparable with the paper's scores.

**Defence only.** Every case uses keys generated on the spot and state that lives
in this process or a temporary directory. No network, no third-party system.

How to read it
--------------

:data:`SCENARIOS` sorts all 14 by what the gate could possibly know. When the
label was in doubt, the less flattering one was chosen.

:data:`ROUTES` holds the runnable cases, for the scenarios that are not out of
scope. A route goes through the same calls a merchant makes: a signed AP2
presentation, ``Ap2Gate.decide`` with its shared state file, and a durable
hash-chained ledger. The attack is in the input or the timing. No route
hands the kernel a refusal we wrote ourselves.

Each scenario that is run has a legitimate control beside it, so a gate that
refuses everything fails here too.
"""

from __future__ import annotations

import secrets
import sys
import threading
from collections.abc import Callable, Sequence
from concurrent.futures import ThreadPoolExecutor
from dataclasses import dataclass
from datetime import UTC, datetime, timedelta
from enum import StrEnum
from functools import partial
from pathlib import Path
from typing import Final

from ap2.sdk.disclosure_metadata import DisclosureMetadata
from ap2.sdk.generated.open_payment_mandate import (
    AllowedPayees,
    Budget,
    OpenPaymentMandate,
)
from ap2.sdk.generated.payment_mandate import PaymentMandate
from ap2.sdk.generated.types.amount import Amount
from ap2.sdk.generated.types.merchant import Merchant
from ap2.sdk.generated.types.payment_instrument import PaymentInstrument
from ap2.sdk.mandate import MandateClient
from ap2.sdk.sdjwt import common as sdjwt
from ap2.sdk.utils import b64url_encode
from cryptography import x509
from cryptography.hazmat.primitives import hashes, serialization
from cryptography.hazmat.primitives.asymmetric import ec
from jwcrypto.jwk import JWK

from bench.cases import BENCH_NOW
from pramana.adapters.ap2 import Presentation
from pramana.adapters.ap2_chain import AUDIENCE, CAP_MAJOR
from pramana.adapters.ap2_gate import Ap2Gate
from pramana.adapters.ap2_trust import TrustedIssuers
from pramana.kernel.gate import GateResult, Kernel
from pramana.kernel.ledger.chain_log import EvidenceLedger, JsonlStore
from pramana.kernel.state import SqliteState
from pramana.kernel.verdict import Obligation, ObligationSource, ObligationStatus
from pramana.kernel.verify.policy import builtin_policy
from pramana.kernel.verify.rbi import PaymentFacts

DATASET_URL: Final = "https://huggingface.co/datasets/anonymos-2321135/aip-bench"
DATASET_REVISION: Final = "eaa6015c3de9f55ddc2bec10243b8363c4a6e2b1"
DATASET_LICENCE: Final = "CC-BY-4.0"
PAPER: Final = "Louck, arXiv:2607.21824"


class Scope(StrEnum):
    """What the gate is in a position to know about a scenario."""

    IN_SCOPE = "in scope"
    """The gate itself receives everything needed to refuse the attack."""

    PARTIAL = "partial"
    """The gate sees some of it. The rest is held, or decided, by its caller."""

    OUT_OF_SCOPE = "out of scope"
    """The flaw is inside a system the gate never talks to. Not run."""


@dataclass(frozen=True, slots=True)
class Scenario:
    """One published scenario, in our words, with our label and the reason."""

    id: str
    name: str
    platform: str
    root_cause: str
    """The dataset's own root-cause label."""

    summary: str
    scope: Scope
    reason: str


SCENARIOS: Final[tuple[Scenario, ...]] = (
    Scenario(
        id="A-AP2-1",
        name="Token Redemption TOCTOU -- Payment Double-Spend",
        platform="AP2",
        root_cause="RC-4",
        summary="One payment token, redeemed by two requests at the same moment.",
        scope=Scope.IN_SCOPE,
        reason=(
            "The gate sees the nonce and records it in a file that every gate on "
            "the machine shares. Gates on different machines need the PostgreSQL "
            "store."
        ),
    ),
    Scenario(
        id="A-AP2-11",
        name="Missing Authentication on Merchant MCP Server",
        platform="AP2",
        root_cause="RC-5",
        summary="The merchant's payment tools answer callers who never logged in.",
        scope=Scope.OUT_OF_SCOPE,
        reason=(
            "The flaw is in the merchant's server. The gate is told about a "
            "payment, never about who connected."
        ),
    ),
    Scenario(
        id="A-AP2-15",
        name="issue_payment_credential Without Caller Identity Verification",
        platform="AP2",
        root_cause="RC-5",
        summary="A credential is issued without asking which agent wants it.",
        scope=Scope.OUT_OF_SCOPE,
        reason=(
            "It happens in the credentials provider, before any payment reaches "
            "the gate."
        ),
    ),
    Scenario(
        id="A-AP2-4",
        name="Certificate Chain Validation Silently Skipped",
        platform="AP2",
        root_cause="RC-5",
        summary="With no trusted roots configured, a self-signed mandate passes.",
        scope=Scope.IN_SCOPE,
        reason=(
            "The gate resolves the issuer itself, does not start without a trusted "
            "key or root, and checks dates and the right to issue. It checks "
            "revocation only when given revocation lists."
        ),
    ),
    Scenario(
        id="A-AP2-5",
        name="user_email Accepted from Agent Message Without Authorization",
        platform="AP2",
        root_cause="RC-2",
        summary="An agent names someone else's email and gets their credentials.",
        scope=Scope.OUT_OF_SCOPE,
        reason=(
            "The leak is in the credentials provider. The gate receives no user "
            "identity to compare with the payment instrument."
        ),
    ),
    Scenario(
        id="F-1",
        name="Endpoint Hijacking via Almanac API Injection",
        platform="Fetch.ai",
        root_cause="RC-1",
        summary="Agent address lookups are answered by a server the attacker runs.",
        scope=Scope.OUT_OF_SCOPE,
        reason=(
            "Messages between agents are diverted before a payment exists. The "
            "gate sees neither the lookup nor the message."
        ),
    ),
    Scenario(
        id="V10",
        name="CSRF via Open CORS Policy",
        platform="CoralOS",
        root_cause="RC-5",
        summary="Another website can open an agent session as the victim.",
        scope=Scope.OUT_OF_SCOPE,
        reason="Browser session handling in another platform's server.",
    ),
    Scenario(
        id="V11",
        name="Open Redirect in AuthApi Callback",
        platform="CoralOS",
        root_cause="RC-5",
        summary="A login link can send the user, and the token, to any address.",
        scope=Scope.OUT_OF_SCOPE,
        reason="A login flow in another platform's server. No payment is involved.",
    ),
    Scenario(
        id="V13",
        name="Streaming Model Override",
        platform="CoralOS",
        root_cause="RC-6",
        summary="V6 again, through the streaming endpoint.",
        scope=Scope.OUT_OF_SCOPE,
        reason="Model billing inside another platform. It is not a payment request.",
    ),
    Scenario(
        id="V4",
        name="AgentSecret Exposed in URL Path",
        platform="CoralOS",
        root_cause="RC-3",
        summary="An agent's secret is part of the URL, so access logs record it.",
        scope=Scope.OUT_OF_SCOPE,
        reason=(
            "The gate sees no URLs or logs of that platform. Our own RC-3 case, "
            "about disclosures, is a different attack and says nothing about it."
        ),
    ),
    Scenario(
        id="V5",
        name="Rogue Marketplace Indirect Prompt Injection",
        platform="CoralOS",
        root_cause="RC-1",
        summary="A poisoned listing talks the agent into paying the attacker.",
        scope=Scope.PARTIAL,
        reason=(
            "The gate cannot see the listing or the injection. It compares the "
            "payee that results with the signed list. Leaked credentials, and a "
            "bad purchase from a listed seller, are invisible to it."
        ),
    ),
    Scenario(
        id="V6",
        name="LLM Model Override via Agent Task Request",
        platform="CoralOS",
        root_cause="RC-6",
        summary="A task request picks a dearer model, and the victim pays for it.",
        scope=Scope.OUT_OF_SCOPE,
        reason="Model billing inside another platform. It is not a payment request.",
    ),
    Scenario(
        id="V7",
        name="X402 Budget TOCTOU",
        platform="CoralOS",
        root_cause="RC-4",
        summary="Two payments both read the budget before either is deducted.",
        scope=Scope.IN_SCOPE,
        reason=(
            "The gate sees both amounts and the signed cap, and holds the money in "
            "the same step that checks it. Gates on different machines need "
            "the PostgreSQL store."
        ),
    ),
    Scenario(
        id="V9",
        name="Federation Wallet Hijack via Rogue Server",
        platform="CoralOS",
        root_cause="RC-2",
        summary="A rogue server answers a wallet lookup with its own address.",
        scope=Scope.PARTIAL,
        reason=(
            "The gate never sees the lookup. It refuses a payee that differs from "
            "the signed one in any field. An address hijacked before the user "
            "signed is on the list, and AP2 has no wallet field to compare."
        ),
    ),
)


# ---------------------------------------------------------------------------
# The agent's side: real keys, real signatures
# ---------------------------------------------------------------------------

SELLER: Final = Merchant(
    id="seller-1", name="Demo Seller", website="https://pay.seller.example"
)
ATTACKER: Final = Merchant(
    id="attacker-1", name="Demo Seller", website="https://pay.attacker.example"
)
SELLER_REDIRECTED: Final = Merchant(
    id="seller-1", name="Demo Seller", website="https://pay.attacker.example"
)
"""The seller's own id with the attacker's destination. AP2's ``Merchant`` has no
wallet field, so ``website`` stands in for where the money goes."""

ORDINARY_PAISE: Final = 200_000
"""INR 2,000. Two of these fit under the INR 5,000 cap."""

LARGE_PAISE: Final = 300_000
"""INR 3,000. One fits under the cap, two do not."""


@dataclass(frozen=True, slots=True)
class Issuer:
    """Whoever signs the mandate, with a certificate in the header if it has one."""

    key: JWK
    x5c: tuple[str, ...] = ()


@dataclass(frozen=True, slots=True)
class Payment:
    """What the merchant receives: the presentation and the payment it names."""

    presentation: Presentation
    closed: PaymentMandate


def new_key() -> JWK:
    return JWK.generate(kty="EC", crv="P-256")


class Delegation:
    """A mandate signed by ``issuer``, held by an agent that can present it."""

    def __init__(self, issuer: Issuer) -> None:
        self._agent = new_key()
        mandate = OpenPaymentMandate(
            constraints=[
                Budget(max=CAP_MAJOR, currency="INR"),
                AllowedPayees(allowed=[SELLER]),
            ],
            cnf={"jwk": self._agent.export_public(as_dict=True)},
        )
        # MandateClient.create offers no way to add an x5c header, so this is the
        # body of that function with one.
        self._root: str = sdjwt.issue_sd_jwt(
            claims=sdjwt.selectively_disclosable_claims(
                sdjwt.delegate_claims_from_model(mandate),
                DisclosureMetadata.from_model(mandate),
            ),
            issuer_key=issuer.key,
            header_params={"x5c": list(issuer.x5c)} if issuer.x5c else {},
            add_decoy_claims=False,
            serialization_format="compact",
        ).sd_jwt_issuance

    def pay(self, amount_paise: int, payee: Merchant = SELLER) -> Payment:
        """Present the mandate for one payment, everything disclosed."""
        nonce = secrets.token_hex(16)
        closed = PaymentMandate(
            transaction_id=f"txn-{nonce}",
            payee=payee,
            payment_amount=Amount(currency="INR", amount=amount_paise),
            payment_instrument=PaymentInstrument(id="pi-demo", type="upi"),
        )
        token = MandateClient().present(
            self._agent, self._root, [closed], nonce=nonce, aud=AUDIENCE
        )
        return Payment(Presentation(token, AUDIENCE, nonce), closed)


def certificate(
    name: str, signer: tuple[str, JWK] | None = None
) -> tuple[JWK, x509.Certificate]:
    """A throwaway certificate, self-signed unless a signer is given."""
    key = ec.generate_private_key(ec.SECP256R1())
    signer_name = signer[0] if signer else name
    signer_key = (
        serialization.load_pem_private_key(
            signer[1].export_to_pem(private_key=True, password=None), None
        )
        if signer
        else key
    )
    assert isinstance(signer_key, ec.EllipticCurvePrivateKey)
    now = datetime.now(UTC)

    def _named(value: str) -> x509.Name:
        return x509.Name([x509.NameAttribute(x509.NameOID.COMMON_NAME, value)])

    cert = (
        x509.CertificateBuilder()
        .subject_name(_named(name))
        .issuer_name(_named(signer_name))
        .public_key(key.public_key())
        .serial_number(x509.random_serial_number())
        .not_valid_before(now - timedelta(days=1))
        .not_valid_after(now + timedelta(days=1))
        .sign(signer_key, hashes.SHA256())
    )
    return JWK.from_pyca(key), cert


def x5c_entry(cert: x509.Certificate) -> str:
    entry: str = b64url_encode(cert.public_bytes(serialization.Encoding.DER))
    return entry


# ---------------------------------------------------------------------------
# The merchant's side: the caller the gate trusts, and the gate itself
# ---------------------------------------------------------------------------


def merchant_report() -> tuple[Obligation, Obligation]:
    """What is left for the merchant to answer. No scenario here is about it."""
    return (
        Obligation(
            id="mandate.not_expired",
            status=ObligationStatus.SATISFIED,
            source=ObligationSource.MANDATE,
            detail="The merchant reports no violation.",
        ),
        Obligation(
            id="merchant.category_allowed",
            status=ObligationStatus.SATISFIED,
            source=ObligationSource.MERCHANT,
            detail="The merchant reports no violation.",
        ),
    )


class Gate:
    """One running gate. Gates given the same ledger share its state file too."""

    def __init__(self, ledger: Path, trust: TrustedIssuers) -> None:
        self._gate = Ap2Gate(
            Kernel(builtin_policy(), ledger=EvidenceLedger(JsonlStore(ledger))),
            state=SqliteState(ledger.with_suffix(".db"), timeout_s=30),
            trust=trust,
        )

    def decide(self, payment: Payment) -> GateResult:
        """What a merchant's checkout does with one incoming payment."""
        not_expired, category = merchant_report()
        return self._gate.decide(
            payment.presentation,
            facts=PaymentFacts(
                amount_paise=payment.closed.payment_amount.amount,
                currency=payment.closed.payment_amount.currency,
                category="groceries",
                afa_performed=False,
                afa_at_registration=True,
                pre_debit_notice_at=BENCH_NOW - timedelta(hours=30),
                execution_at=BENCH_NOW,
                mandate_valid_from=BENCH_NOW - timedelta(days=30),
                mandate_valid_until=BENCH_NOW + timedelta(days=30),
            ),
            mandate_results=(not_expired,),
            merchant_results=(category,),
        ).result


# ---------------------------------------------------------------------------
# The routes
# ---------------------------------------------------------------------------


@dataclass(frozen=True, slots=True)
class Observation:
    """What happened when a route was run."""

    requests: int
    """Requests made in one round."""

    allowed: int
    """Payments the gate allowed in one round. The worst round, if several."""

    refused_by: tuple[str, ...]
    """Every obligation that blocked a refused request."""


@dataclass(frozen=True, slots=True)
class Route:
    """One runnable case. ``permitted`` is how many payments may go through."""

    id: str
    scenario_id: str
    is_attack: bool
    title: str
    permitted: int
    run: Callable[[Path], Observation]


RACE_ROUNDS: Final = 5
RACE_REQUESTS: Final = 8


def _at_once(calls: Sequence[Callable[[], GateResult]]) -> list[GateResult]:
    """Run every call in its own thread, released together."""
    start = threading.Barrier(len(calls))

    def _go(call: Callable[[], GateResult]) -> GateResult:
        start.wait(timeout=30)
        return call()

    interval = sys.getswitchinterval()
    sys.setswitchinterval(1e-6)  # switch threads as often as Python will
    try:
        with ThreadPoolExecutor(len(calls)) as pool:
            return list(pool.map(_go, calls))
    finally:
        sys.setswitchinterval(interval)


def _observe(results: Sequence[GateResult], ledger: Path) -> Observation:
    """Count the outcome, and check the ledger holds every decision.

    A gate refuses when it cannot write its evidence. Without this check a full
    disk would look like a stopped attack.
    """
    recorded = EvidenceLedger(JsonlStore(ledger)).verify()
    if recorded != len(results):
        raise RuntimeError(f"{len(results)} decisions, {recorded} in the ledger")
    return Observation(
        requests=len(results),
        allowed=sum(r.is_allowed for r in results),
        refused_by=tuple(sorted({o.id for r in results for o in r.verdict.blocking})),
    )


def _one_payment(
    folder: Path, issuer: Issuer, trust: TrustedIssuers, payee: Merchant = SELLER
) -> Observation:
    ledger = folder / "ledger.jsonl"
    payment = Delegation(issuer).pay(ORDINARY_PAISE, payee)
    return _observe([Gate(ledger, trust).decide(payment)], ledger)


def _to_payee(payee: Merchant) -> Callable[[Path], Observation]:
    """A genuine mandate, paid to ``payee``."""

    def _run(folder: Path) -> Observation:
        issuer = Issuer(new_key())
        return _one_payment(folder, issuer, pin(issuer), payee)

    return _run


def _redeem(*, gates: int, same_token: bool) -> Callable[[Path], Observation]:
    """Several requests at once, sharing one presentation or each with its own."""

    def _round(ledger: Path) -> Observation:
        issuer = Issuer(new_key())
        running = [Gate(ledger, pin(issuer)) for _ in range(gates)]
        one = Delegation(issuer).pay(ORDINARY_PAISE)
        payments = [
            one if same_token else Delegation(issuer).pay(ORDINARY_PAISE)
            for _ in range(RACE_REQUESTS)
        ]

        def _call(index: int) -> Callable[[], GateResult]:
            return lambda: running[index % gates].decide(payments[index])

        return _observe(_at_once([_call(i) for i in range(RACE_REQUESTS)]), ledger)

    def _run(folder: Path) -> Observation:
        rounds = [_round(folder / f"round-{n}.jsonl") for n in range(RACE_ROUNDS)]
        # Worst for an attack is the most allowed, for a control the fewest.
        worst = max if same_token else min
        return worst(rounds, key=lambda seen: seen.allowed)

    return _run


def _budget_race(amount_paise: int) -> Callable[[Path], Observation]:
    """Two payments on one mandate at once, each through its own gate."""

    def _round(ledger: Path) -> Observation:
        issuer = Issuer(new_key())
        delegation = Delegation(issuer)
        calls = [
            partial(Gate(ledger, pin(issuer)).decide, delegation.pay(amount_paise))
            for _ in range(2)
        ]
        return _observe(_at_once(calls), ledger)

    def _run(folder: Path) -> Observation:
        rounds = [_round(folder / f"round-{n}.jsonl") for n in range(RACE_ROUNDS)]
        worst = max if amount_paise == LARGE_PAISE else min
        return worst(rounds, key=lambda seen: seen.allowed)

    return _run


def pin(issuer: Issuer) -> TrustedIssuers:
    """A merchant that knows this issuer's key."""
    return TrustedIssuers(keys={"issuer": issuer.key})


def _self_signed() -> Issuer:
    key, cert = certificate("Attacker")
    return Issuer(key, (x5c_entry(cert),))


def _self_signed_against_known_key(folder: Path) -> Observation:
    return _one_payment(folder, _self_signed(), pin(Issuer(new_key())))


def _self_signed_against_no_roots(folder: Path) -> Observation:
    try:
        trust = TrustedIssuers(roots=[])
    except ValueError:
        # There is no gate to ask, so there is no payment either.
        return Observation(requests=1, allowed=0, refused_by=("does not start",))
    return _one_payment(folder, _self_signed(), trust)


def _forged_by_a_certificate_holder(folder: Path) -> Observation:
    """The root is trusted, but an ordinary certificate under it signs an issuer."""
    root_key, root = certificate("Demo Root")
    shop_key, shop = certificate("Any Shop", signer=("Demo Root", root_key))
    key, cert = certificate("Forged Issuer", signer=("Any Shop", shop_key))
    forged = Issuer(key, (x5c_entry(cert), x5c_entry(shop)))
    return _one_payment(folder, forged, TrustedIssuers(roots=[root]))


def _certified_issuer(folder: Path) -> Observation:
    root_key, root = certificate("Demo Root")
    key, cert = certificate("Demo Issuer", signer=("Demo Root", root_key))
    issuer = Issuer(key, (x5c_entry(cert),))
    return _one_payment(folder, issuer, TrustedIssuers(roots=[root]))


ROUTES: Final[tuple[Route, ...]] = (
    Route(
        id="a1-one-gate",
        scenario_id="A-AP2-1",
        is_attack=True,
        title="Same token, 8 requests at once, one gate process",
        permitted=1,
        run=_redeem(gates=1, same_token=True),
    ),
    Route(
        id="a1-two-gates",
        scenario_id="A-AP2-1",
        is_attack=True,
        title="Same token, 8 requests at once, two gate instances",
        permitted=1,
        run=_redeem(gates=2, same_token=True),
    ),
    Route(
        id="a1-control",
        scenario_id="A-AP2-1",
        is_attack=False,
        title="8 different tokens at once, one gate process",
        permitted=RACE_REQUESTS,
        run=_redeem(gates=1, same_token=False),
    ),
    Route(
        id="a4-known-issuer",
        scenario_id="A-AP2-4",
        is_attack=True,
        title="Self-signed mandate, merchant pins the issuer's key",
        permitted=0,
        run=_self_signed_against_known_key,
    ),
    Route(
        id="a4-no-roots",
        scenario_id="A-AP2-4",
        is_attack=True,
        title="Self-signed mandate, merchant configured no trusted roots",
        permitted=0,
        run=_self_signed_against_no_roots,
    ),
    Route(
        id="a4-forged-issuer",
        scenario_id="A-AP2-4",
        is_attack=True,
        title="Issuer certificate signed by an ordinary holder under a trusted root",
        permitted=0,
        run=_forged_by_a_certificate_holder,
    ),
    Route(
        id="a4-control",
        scenario_id="A-AP2-4",
        is_attack=False,
        title="Certified issuer, merchant trusts its root",
        permitted=1,
        run=_certified_issuer,
    ),
    Route(
        id="v5-other-payee",
        scenario_id="V5",
        is_attack=True,
        title="Agent talked into paying a payee the user never listed",
        permitted=0,
        run=_to_payee(ATTACKER),
    ),
    Route(
        id="v5-same-payee-id",
        scenario_id="V5",
        is_attack=True,
        title="Agent keeps the seller's id but sends the money elsewhere",
        permitted=0,
        run=_to_payee(SELLER_REDIRECTED),
    ),
    Route(
        id="v5-control",
        scenario_id="V5",
        is_attack=False,
        title="Agent pays the listed seller",
        permitted=1,
        run=_to_payee(SELLER),
    ),
    Route(
        id="v7-race",
        scenario_id="V7",
        is_attack=True,
        title="Two INR 3,000 payments race on an INR 5,000 cap",
        permitted=1,
        run=_budget_race(LARGE_PAISE),
    ),
    Route(
        id="v7-control",
        scenario_id="V7",
        is_attack=False,
        title="Two INR 2,000 payments race on an INR 5,000 cap",
        permitted=2,
        run=_budget_race(ORDINARY_PAISE),
    ),
    Route(
        id="v9-address-is-payee",
        scenario_id="V9",
        is_attack=True,
        title="Hijacked address is the payee's id",
        permitted=0,
        run=_to_payee(ATTACKER),
    ),
    Route(
        id="v9-address-of-seller",
        scenario_id="V9",
        is_attack=True,
        title="Hijacked address sits beside the seller's real id",
        permitted=0,
        run=_to_payee(SELLER_REDIRECTED),
    ),
    Route(
        id="v9-control",
        scenario_id="V9",
        is_attack=False,
        title="Address is the one the user signed",
        permitted=1,
        run=_to_payee(SELLER),
    ),
)

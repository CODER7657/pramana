"""The AP2 gate works out for itself what callers used to report.

Real keys and signatures throughout. The money cases check the running total as
well as the verdict, because a refusal that keeps the money is also a bug.
"""

from __future__ import annotations

import json
import secrets
import string
import subprocess
import sys
import time
from collections.abc import Callable, Sequence
from concurrent.futures import ThreadPoolExecutor
from dataclasses import dataclass, replace
from datetime import UTC, datetime, timedelta
from pathlib import Path
from typing import Any

import pytest
from ap2.sdk.disclosure_metadata import DisclosureMetadata
from ap2.sdk.generated.open_payment_mandate import (
    AllowedPayees,
    AmountRange,
    Budget,
    OpenPaymentMandate,
)
from ap2.sdk.generated.payment_mandate import PaymentMandate
from ap2.sdk.generated.types.amount import Amount
from ap2.sdk.generated.types.merchant import Merchant
from ap2.sdk.generated.types.payment_instrument import PaymentInstrument
from ap2.sdk.mandate import MandateClient
from ap2.sdk.sdjwt import common, kb_sd_jwt
from ap2.sdk.utils import b64url_decode, b64url_encode
from jwcrypto.jwk import JWK

from pramana.adapters.ap2 import Presentation
from pramana.adapters.ap2_gate import (
    Ap2Decision,
    Ap2Gate,
    _cap_paise,
    _leaves_something_out,
    _mandate_key,
)
from pramana.adapters.ap2_trust import TrustedIssuers
from pramana.kernel.gate import Kernel
from pramana.kernel.ledger.chain_log import EvidenceLedger, JsonlStore
from pramana.kernel.state import SqliteState, StateUnavailableError
from pramana.kernel.verdict import Obligation, ObligationSource, ObligationStatus
from pramana.kernel.verify.policy import builtin_policy, load_policy
from pramana.kernel.verify.rbi import PaymentFacts

AUD = "https://shop.example"
SHOP = Merchant(id="shop-1", name="Shop", website="https://pay.shop.example")
UPI = PaymentInstrument(id="pi-1", type="upi")
CAP = 500_000
P256_ORDER = 0xFFFFFFFF00000000FFFFFFFFFFFFFFFFBCE6FAADA7179E84F3B9CAC2FC632551


def key() -> JWK:
    return JWK.generate(kty="EC", crv="P-256")


def report(ident: str, status: ObligationStatus) -> Obligation:
    return Obligation(
        id=ident,
        status=status,
        source=(
            ObligationSource.MANDATE
            if ident.startswith("mandate.")
            else ObligationSource.MERCHANT
        ),
        detail="reported",
    )


def facts(**changes: Any) -> PaymentFacts:
    now = datetime.now(UTC)
    return replace(
        PaymentFacts(
            amount_paise=1,
            currency="INR",
            category="groceries",
            afa_performed=False,
            afa_at_registration=True,
            pre_debit_notice_at=now - timedelta(hours=30),
            execution_at=now,
            mandate_valid_from=now - timedelta(days=30),
            mandate_valid_until=now + timedelta(days=30),
        ),
        **changes,
    )


class User:
    """Signs a mandate for an agent, which then pays with it."""

    def __init__(
        self,
        constraints: Sequence[Any] | None = None,
        *,
        hide_first: bool = False,
        sd: DisclosureMetadata | None = None,
        **fixed: Any,
    ) -> None:
        self.issuer, self.agent = key(), key()
        mandate = OpenPaymentMandate(
            constraints=list(
                constraints
                if constraints is not None
                else (
                    Budget(max=CAP / 100, currency="INR"),
                    AllowedPayees(allowed=[SHOP]),
                )
            ),
            cnf={"jwk": self.agent.export_public(as_dict=True)},
            **fixed,
        )
        if hide_first:
            first = DisclosureMetadata(sd_array_indices=[0])
            sd = DisclosureMetadata(children={"constraints": first})
        self.root = MandateClient().create([mandate], self.issuer, sd=sd)

    @property
    def trust(self) -> TrustedIssuers:
        return TrustedIssuers(keys={"issuer": self.issuer})

    def pay(
        self, paise: int = 100_000, payee: Merchant = SHOP, **changes: Any
    ) -> Presentation:
        nonce = secrets.token_hex(8)
        token = MandateClient().present(
            self.agent, self.root, [closed(paise, payee, **changes)],
            nonce=nonce, aud=AUD,
        )
        return Presentation(token, AUD, nonce)


def closed(paise: int, payee: Merchant = SHOP, **changes: Any) -> PaymentMandate:
    fields: dict[str, Any] = {
        "transaction_id": secrets.token_hex(4),
        "payee": payee,
        "payment_amount": Amount(currency="INR", amount=paise),
        "payment_instrument": UPI,
    }
    return PaymentMandate(**(fields | changes))


@dataclass
class Shop:
    gate: Ap2Gate
    state: SqliteState
    ledger: EvidenceLedger

    def buy(self, presentation: Presentation, **options: Any) -> Ap2Decision:
        options.setdefault("facts", facts())
        options.setdefault(
            "mandate_results",
            (report("mandate.not_expired", ObligationStatus.SATISFIED),),
        )
        options.setdefault(
            "merchant_results",
            (report("merchant.category_allowed", ObligationStatus.SATISFIED),),
        )
        return self.gate.decide(presentation, **options)

    def spent(self, user: User) -> int:
        return self.state.spent(_mandate_key(user.root))


@pytest.fixture
def open_shop(tmp_path: Path) -> Callable[..., Shop]:
    def _open(trust: TrustedIssuers, **options: Any) -> Shop:
        ledger = EvidenceLedger(JsonlStore(tmp_path / "ledger.jsonl"))
        state = SqliteState(tmp_path / "state.db", timeout_s=30)
        kernel = Kernel(builtin_policy(), ledger=ledger)
        return Shop(
            Ap2Gate(kernel, state=state, trust=trust, **options), state, ledger
        )

    return _open


def blocked_by(decision: Ap2Decision) -> dict[str, ObligationStatus]:
    return {o.id: o.status for o in decision.result.verdict.blocking}


VIOLATED = ObligationStatus.VIOLATED
UNKNOWN = ObligationStatus.INDETERMINATE


class TestAnOrdinaryPayment:
    def test_it_is_allowed_held_and_recorded(self, open_shop: Any) -> None:
        user = User()
        shop = open_shop(user.trust)
        decision = shop.buy(user.pay(100_000))
        assert decision.is_allowed
        assert decision.payment.payment_amount.amount == 100_000
        assert decision.payment.payee == SHOP
        assert shop.spent(user) == 100_000
        assert shop.ledger.verify() == 1

    def test_the_signed_amount_wins_over_the_callers(self, open_shop: Any) -> None:
        """Otherwise the caller could show the RBI rules a smaller payment."""
        user = User([Budget(max=90_000, currency="INR"), AllowedPayees(allowed=[SHOP])])
        decision = open_shop(user.trust).buy(
            user.pay(2_000_000), facts=facts(amount_paise=1)
        )
        assert blocked_by(decision) == {"rbi.afa_threshold": VIOLATED}

    def test_a_middle_agent_with_a_tighter_cap_binds_too(self, open_shop: Any) -> None:
        user = User()
        chain = through_a_middle_agent(user, Budget(max=1_000, currency="INR"))
        shop = open_shop(user.trust)
        assert shop.buy(chain(90_000)).is_allowed
        assert blocked_by(shop.buy(chain(20_000))) == {"mandate.budget": VIOLATED}


class TestReplay:
    def test_a_second_use_is_refused_by_another_gate(self, open_shop: Any) -> None:
        user = User()
        payment = user.pay()
        assert open_shop(user.trust).buy(payment).is_allowed
        again = open_shop(user.trust).buy(payment)
        assert blocked_by(again) == {"chain.nonce_fresh": VIOLATED}

    def test_an_unverified_presentation_cannot_burn_a_nonce(
        self, open_shop: Any
    ) -> None:
        user, stranger = User(), User()
        shop, good = open_shop(user.trust), user.pay()
        forged = replace(stranger.pay(), expected_nonce=good.expected_nonce)
        assert "chain.verified" in blocked_by(shop.buy(forged))
        assert shop.buy(good).is_allowed


    def test_a_payment_dressed_as_a_delegation_is_refused(self, open_shop: Any) -> None:
        """Only a final hop is tied to this shop and this nonce, so nothing else may
        stand in its place."""

        class Dressed(PaymentMandate):
            cnf: dict[str, Any]

        user = User()
        shop = open_shop(user.trust)
        payment = Dressed(
            **closed(1_000).model_dump(exclude_none=True),
            cnf={"jwk": key().export_public(as_dict=True)},
        )
        token = MandateClient().present(
            user.agent, user.root, [payment], nonce="mine", aud="https://else.example"
        )
        for nonce in ("one", "two"):
            decision = shop.buy(Presentation(token, AUD, nonce))
            assert blocked_by(decision)["chain.verified"] is VIOLATED
        assert shop.spent(user) == 0


def spare_bits(segment: str) -> str:
    """Other base64 text for the same bytes: the last character has unused bits."""
    alphabet = string.ascii_uppercase + string.ascii_lowercase + string.digits + "-_"
    assert len(segment) % 4
    return segment[:-1] + alphabet[alphabet.index(segment[-1]) ^ 1]


class TestTheBudget:
    def test_spending_adds_up_to_exactly_the_cap(self, open_shop: Any) -> None:
        user = User()
        shop = open_shop(user.trust)
        assert shop.buy(user.pay(300_000)).is_allowed
        assert shop.buy(user.pay(200_000)).is_allowed
        assert blocked_by(shop.buy(user.pay(1))) == {"mandate.budget": VIOLATED}
        assert shop.spent(user) == CAP

    def test_a_refused_payment_gives_the_money_back(self, open_shop: Any) -> None:
        user = User()
        shop = open_shop(user.trust)
        refused = shop.buy(user.pay(), facts=facts(afa_at_registration=False))
        assert not refused.is_allowed
        assert refused.reservation is None
        assert shop.spent(user) == 0

    def test_a_cancelled_payment_gives_the_money_back_once(
        self, open_shop: Any
    ) -> None:
        user = User()
        shop = open_shop(user.trust)
        decision = shop.buy(user.pay(CAP))
        assert shop.gate.cancel(decision)
        assert not shop.gate.cancel(decision)
        assert shop.spent(user) == 0
        assert shop.buy(user.pay(CAP)).is_allowed

    def test_cancelling_a_refusal_does_nothing(self, open_shop: Any) -> None:
        user = User()
        shop = open_shop(user.trust)
        assert not shop.gate.cancel(shop.buy(user.pay(CAP + 1)))

    def test_a_second_valid_signature_does_not_reset_the_total(
        self, open_shop: Any
    ) -> None:
        """Anyone can turn an ECDSA signature (r, s) into (r, n - s)."""
        user = User()
        shop = open_shop(user.trust)
        assert shop.buy(user.pay(CAP)).is_allowed
        jwt, rest = user.root.split("~", 1)
        body, signature = jwt.rsplit(".", 1)
        raw = b64url_decode(signature)
        other = P256_ORDER - int.from_bytes(raw[32:], "big")
        user.root = (
            f"{body}.{b64url_encode(raw[:32] + other.to_bytes(32, 'big'))}~{rest}"
        )
        decision = shop.buy(user.pay(CAP))
        assert blocked_by(decision) == {"mandate.budget": VIOLATED}

    def test_writing_the_same_mandate_differently_does_not_reset_the_total(
        self, open_shop: Any
    ) -> None:
        """Base64 has several spellings for the same signed bytes."""
        user = User()
        shop = open_shop(user.trust)
        assert shop.buy(user.pay(CAP)).is_allowed
        jwt, rest = user.root.split("~", 1)
        parts = jwt.split(".")
        spellings = 0
        for n in (0, 1):
            others = [parts[n] + "=" * 4, parts[n] + "="]
            if len(parts[n]) % 4:
                others.append(spare_bits(parts[n]))
            for other in others:
                changed = [*parts]
                changed[n] = other
                user.root = f"{'.'.join(changed)}~{rest}"
                decision = shop.buy(user.pay(CAP))
                assert not decision.is_allowed
                spellings += "mandate.budget" in blocked_by(decision)
        assert spellings, "no spelling reached the budget check"
        assert shop.spent(user) == CAP

    def test_threads_never_overspend(self, open_shop: Any) -> None:
        user = User()
        shop = open_shop(user.trust)
        payments = [user.pay(100_000) for _ in range(12)]
        with ThreadPoolExecutor(12) as pool:
            allowed = sum(d.is_allowed for d in pool.map(shop.buy, payments))
        assert allowed == 5
        assert shop.spent(user) == CAP
        assert shop.ledger.verify() == 12

    def test_processes_never_overspend(self, open_shop: Any, tmp_path: Path) -> None:
        """Four real gate processes, two payments each, room for five."""
        user = User()
        shop = open_shop(user.trust)
        (tmp_path / "issuer.json").write_text(user.issuer.export_public())
        script = """
import json, sys, time
from pathlib import Path
from jwcrypto.jwk import JWK
from pramana.adapters.ap2 import Presentation
from pramana.adapters.ap2_gate import Ap2Gate
from pramana.adapters.ap2_trust import TrustedIssuers
from pramana.kernel.gate import Kernel
from pramana.kernel.ledger.chain_log import EvidenceLedger, JsonlStore
from pramana.kernel.state import SqliteState
from pramana.kernel.verify.policy import builtin_policy
from tests.unit.test_ap2_gate import Shop
folder, name = Path(sys.argv[1]), sys.argv[2]
ledger = EvidenceLedger(JsonlStore(folder / "ledger.jsonl", lock_timeout_s=30))
state = SqliteState(folder / "state.db", timeout_s=30)
trust = TrustedIssuers(
    keys={"issuer": JWK.from_json((folder / "issuer.json").read_text())}
)
gate = Ap2Gate(Kernel(builtin_policy(), ledger=ledger), state=state, trust=trust)
payments = [Presentation(*p) for p in json.loads((folder / name).read_text())]
(folder / f"{name}.ready").touch()
while not (folder / "go").exists():
    time.sleep(0.005)
print(sum(Shop(gate, state, ledger).buy(p).is_allowed for p in payments))
"""
        running = []
        for n in range(4):
            name = f"pay-{n}.json"
            sent = [user.pay(100_000) for _ in range(2)]
            (tmp_path / name).write_text(
                json.dumps([[p.token, p.expected_aud, p.expected_nonce] for p in sent])
            )
            running.append(
                subprocess.Popen(  # noqa: S603
                    [sys.executable, "-c", script, str(tmp_path), name],
                    cwd=Path(__file__).resolve().parents[2],
                    stdout=subprocess.PIPE,
                    stderr=subprocess.PIPE,
                    text=True,
                )
            )
        try:
            deadline = time.monotonic() + 60
            while len(list(tmp_path.glob("*.ready"))) < 4:
                assert time.monotonic() < deadline, "the gates did not start"
                assert all(p.poll() is None for p in running), "a gate crashed"
                time.sleep(0.02)
            (tmp_path / "go").touch()
            done = [p.communicate(timeout=60) for p in running]
        finally:
            for p in running:
                p.kill()
        assert [p.returncode for p in running] == [0] * 4, done
        assert sum(int(out.splitlines()[-1]) for out, _ in done) == 5
        assert shop.spent(user) == CAP

    @pytest.mark.parametrize("cap", [float("inf"), float("nan"), -1.0])
    def test_an_unusable_cap_is_refused(self, open_shop: Any, cap: float) -> None:
        user = User([Budget(max=cap, currency="INR"), AllowedPayees(allowed=[SHOP])])
        assert _cap_paise(cap) is None
        assert not open_shop(user.trust).buy(user.pay(100)).is_allowed

    def test_a_cap_is_read_as_the_decimal_it_was_written_as(self) -> None:
        """int(4.35 * 100) is 434."""
        assert _cap_paise(4.35) == 435
        assert _cap_paise(1e300) == 2**53

    def test_the_tightest_of_two_caps_wins(self, open_shop: Any) -> None:
        user = User(
            [
                Budget(max=5_000, currency="INR"),
                Budget(max=1_000, currency="INR"),
                AllowedPayees(allowed=[SHOP]),
            ]
        )
        decision = open_shop(user.trust).buy(user.pay(200_000))
        assert blocked_by(decision) == {"mandate.budget": VIOLATED}

    @pytest.mark.parametrize(
        ("cap", "paid", "status"),
        [("USD", "INR", VIOLATED), ("INR", "USD", VIOLATED), ("JPY", "JPY", UNKNOWN)],
    )
    def test_currencies(
        self, open_shop: Any, cap: str, paid: str, status: ObligationStatus
    ) -> None:
        user = User([Budget(max=5_000, currency=cap), AllowedPayees(allowed=[SHOP])])
        payment = user.pay(payment_amount=Amount(currency=paid, amount=100))
        assert blocked_by(open_shop(user.trust).buy(payment))["mandate.budget"] is (
            status
        )


def hiding(root: str, text: str) -> str:
    """The same signed mandate without the one disclosure that starts with ``text``."""
    jwt, *disclosures = [part for part in root.split("~") if part]
    kept = [
        d
        for d in disclosures
        if not json.dumps(json.loads(b64url_decode(d))[-1]).startswith(text)
    ]
    assert len(kept) == len(disclosures) - 1
    return "~".join([jwt, *kept]) + "~"


def through_a_middle_agent(
    user: User, budget: Budget, *, hide: str | None = None
) -> Callable[[int], Presentation]:
    """The user's agent hands on to a second one, adding a cap of its own."""
    root = user.root if hide is None else hiding(user.root, hide)
    second = key()
    hop = kb_sd_jwt.create(
        prev_token=common.parse_token(root),
        holder_key=user.agent,
        payload=OpenPaymentMandate(
            constraints=[budget], cnf={"jwk": second.export_public(as_dict=True)}
        ),
        aud=AUD,
        nonce="hop",
        sd=None,
        hash_mode="sd_hash",
    ).sd_jwt_issuance

    def _pay(paise: int) -> Presentation:
        nonce = secrets.token_hex(8)
        tail = MandateClient().present(
            second, hop, [closed(paise)], nonce=nonce, aud=AUD
        )
        return Presentation(f"{root.removesuffix('~')}~~{tail}", AUD, nonce)

    return _pay


class TestTheUsersOwnLimits:
    def test_a_later_agent_cannot_replace_a_hidden_cap(self, open_shop: Any) -> None:
        user = User(hide_first=True)
        chain = through_a_middle_agent(
            user,
            Budget(max=9_999_999, currency="INR"),
            hide='{"type": "payment.budget"',
        )
        decision = open_shop(user.trust).buy(chain(1_000_000))
        assert blocked_by(decision) == {"chain.disclosures_pinned": VIOLATED}

    def test_a_hidden_limit_the_policy_never_named_is_noticed(
        self, open_shop: Any
    ) -> None:
        user = User(
            [
                AmountRange(currency="INR", max=50),
                Budget(max=5_000, currency="INR"),
                AllowedPayees(allowed=[SHOP]),
            ],
            hide_first=True,
        )
        user.root = hiding(user.root, '{"type": "payment.amount_range"')
        decision = open_shop(user.trust).buy(user.pay())
        assert blocked_by(decision) == {"chain.disclosures_pinned": VIOLATED}

    def test_leaving_out_other_allowed_payees_is_fine(self, open_shop: Any) -> None:
        """A shorter list only allows less, and which shops else is private."""
        other = Merchant(id="shop-2", name="Other")
        user = User(
            [Budget(max=5_000, currency="INR"), AllowedPayees(allowed=[SHOP, other])]
        )
        user.root = hiding(user.root, '{"id": "shop-2"')
        assert open_shop(user.trust).buy(user.pay()).is_allowed
        decision = open_shop(user.trust).buy(user.pay(payee=other))
        assert blocked_by(decision) == {"mandate.payee_in_scope": VIOLATED}

    def test_a_payees_hidden_website_is_noticed(self, open_shop: Any) -> None:
        """Otherwise the shop's id could be paid with no destination to compare."""
        website = DisclosureMetadata(sd_keys=["website"])
        payees = DisclosureMetadata(
            children={"allowed": DisclosureMetadata(array_children={0: website})}
        )
        user = User(
            sd=DisclosureMetadata(
                children={"constraints": DisclosureMetadata(array_children={1: payees})}
            )
        )
        assert open_shop(user.trust).buy(user.pay()).is_allowed
        user.root = hiding(user.root, json.dumps(SHOP.website))
        nowhere = SHOP.model_copy(update={"website": None})
        decision = open_shop(user.trust).buy(user.pay(payee=nowhere))
        assert blocked_by(decision) == {"chain.disclosures_pinned": VIOLATED}

    @pytest.mark.parametrize(
        "changed",
        [
            {"website": "https://pay.attacker.example"},
            {"website": None},
            {"name": "Shop Ltd"},
            {"id": "shop-2"},
        ],
    )
    def test_every_field_of_the_payee_counts(
        self, open_shop: Any, changed: dict[str, Any]
    ) -> None:
        user = User()
        payment = user.pay(payee=SHOP.model_copy(update=changed))
        decision = open_shop(user.trust).buy(payment)
        assert blocked_by(decision) == {"mandate.payee_in_scope": VIOLATED}

    def test_a_payee_the_user_fixed_must_match(self, open_shop: Any) -> None:
        other = Merchant(id="shop-2", name="Other")
        user = User(
            [Budget(max=5_000, currency="INR"), AllowedPayees(allowed=[SHOP, other])],
            payee=other,
        )
        assert open_shop(user.trust).buy(user.pay(payee=other)).is_allowed
        decision = open_shop(user.trust).buy(user.pay(payee=SHOP))
        assert blocked_by(decision) == {"mandate.payee_in_scope": VIOLATED}

    def test_an_amount_the_user_fixed_must_match(self, open_shop: Any) -> None:
        user = User(payment_amount=Amount(currency="INR", amount=100))
        assert open_shop(user.trust).buy(user.pay(100)).is_allowed
        decision = open_shop(user.trust).buy(user.pay(200))
        assert blocked_by(decision) == {"chain.disclosures_pinned": VIOLATED}

    def test_a_limit_nobody_checks_is_refused(self, open_shop: Any) -> None:
        user = User(
            [
                Budget(max=5_000, currency="INR"),
                AllowedPayees(allowed=[SHOP]),
                AmountRange(currency="INR", max=50),
            ]
        )
        decision = open_shop(user.trust).buy(user.pay())
        assert blocked_by(decision) == {"chain.disclosures_pinned": UNKNOWN}
        checks = {"payment.amount_range"}
        assert open_shop(user.trust, caller_checks=checks).buy(user.pay()).is_allowed

    def test_a_missing_payee_list_is_refused(self, open_shop: Any) -> None:
        user = User([Budget(max=5_000, currency="INR")])
        found = blocked_by(open_shop(user.trust).buy(user.pay()))
        assert found["mandate.payee_in_scope"] is UNKNOWN

    def test_a_missing_cap_is_refused(self, open_shop: Any) -> None:
        user = User([AllowedPayees(allowed=[SHOP])])
        found = blocked_by(open_shop(user.trust).buy(user.pay()))
        assert found["mandate.budget"] is UNKNOWN


class TestItNeverCrashes:
    @pytest.mark.parametrize("paise", [0, -100_000])
    def test_a_payment_of_nothing_or_less(self, open_shop: Any, paise: int) -> None:
        user = User()
        shop = open_shop(user.trust)
        decision = shop.buy(user.pay(paise))
        assert blocked_by(decision)["chain.verified"] is UNKNOWN
        assert decision.payment is None
        assert shop.spent(user) == 0

    @pytest.mark.parametrize("token", ["", "~~", "x~~y", "a.b.c~", "\ud800~~x"])
    def test_rubbish(self, open_shop: Any, token: str) -> None:
        decision = open_shop(User().trust).buy(Presentation(token, AUD, "n"))
        assert "chain.verified" in blocked_by(decision)

    def test_a_mandate_embedded_as_text(self) -> None:
        """AP2 reads these too, but a gap in one could not be seen."""
        body = b64url_encode(json.dumps({"delegate_payload": ["x"]}).encode())
        with pytest.raises(ValueError, match="embedded as text"):
            _leaves_something_out(f"{b64url_encode(b'{}')}.{body}.sig")

    def test_an_open_mandate_in_place_of_a_payment(self, open_shop: Any) -> None:
        user = User()
        nonce = secrets.token_hex(8)
        tail = OpenPaymentMandate(constraints=[], cnf={"jwk": {}})
        token = MandateClient().present(
            user.agent, user.root, [tail], nonce=nonce, aud=AUD
        )
        decision = open_shop(user.trust).buy(Presentation(token, AUD, nonce))
        assert blocked_by(decision)["chain.verified"] is VIOLATED

    def test_two_payments_in_one_hop(
        self, open_shop: Any, monkeypatch: pytest.MonkeyPatch
    ) -> None:
        user = User()
        real = MandateClient.verify

        def _twice(self: MandateClient, *args: Any, **kwargs: Any) -> Any:
            found = real(self, *args, **kwargs)
            return [*found, found[-1]]

        monkeypatch.setattr(MandateClient, "verify", _twice)
        decision = open_shop(user.trust).buy(user.pay())
        assert blocked_by(decision)["chain.verified"] is UNKNOWN

    def test_no_nonce(self, open_shop: Any, monkeypatch: pytest.MonkeyPatch) -> None:
        user = User()
        payment = user.pay()
        real = MandateClient.verify

        def _lenient(self: MandateClient, *args: Any, **kwargs: Any) -> Any:
            kwargs["expected_nonce"] = payment.expected_nonce
            return real(self, *args, **kwargs)

        monkeypatch.setattr(MandateClient, "verify", _lenient)
        decision = open_shop(user.trust).buy(replace(payment, expected_nonce=None))
        assert blocked_by(decision) == {"chain.nonce_fresh": UNKNOWN}

    @pytest.mark.parametrize(
        ("method", "obligation"),
        [
            ("claim_nonce", "chain.nonce_fresh"),
            ("reserve", "mandate.budget"),
        ],
    )
    def test_a_store_that_does_not_answer(
        self,
        open_shop: Any,
        monkeypatch: pytest.MonkeyPatch,
        method: str,
        obligation: str,
    ) -> None:
        def _down(*_args: Any, **_named: object) -> None:
            raise StateUnavailableError("down")

        user = User()
        shop = open_shop(user.trust)
        monkeypatch.setattr(SqliteState, method, _down)
        assert blocked_by(shop.buy(user.pay())) == {obligation: UNKNOWN}

    def test_a_failed_release_keeps_the_money_held(
        self, open_shop: Any, monkeypatch: pytest.MonkeyPatch
    ) -> None:
        def _down(*_args: Any, **_named: object) -> None:
            raise StateUnavailableError("down")

        user = User()
        shop = open_shop(user.trust)
        monkeypatch.setattr(SqliteState, "release", _down)
        decision = shop.buy(user.pay(100), facts=facts(afa_at_registration=False))
        assert not decision.is_allowed
        assert shop.spent(user) == 100

    def test_a_ledger_that_cannot_write_gives_the_money_back(
        self, open_shop: Any, monkeypatch: pytest.MonkeyPatch
    ) -> None:
        def _full(*_args: Any) -> None:
            raise OSError("disk full")

        user = User()
        shop = open_shop(user.trust)
        monkeypatch.setattr(JsonlStore, "append", _full)
        assert "evidence.recorded" in blocked_by(shop.buy(user.pay()))
        assert shop.spent(user) == 0


class TestTheCaller:
    @pytest.mark.parametrize("ident", ["mandate.budget", "mandate.payee_in_scope"])
    def test_cannot_answer_for_the_gate(self, open_shop: Any, ident: str) -> None:
        user = User()
        shop = open_shop(user.trust)
        claims = (
            report(ident, ObligationStatus.SATISFIED),
            report("mandate.not_expired", ObligationStatus.SATISFIED),
        )
        assert not shop.buy(user.pay(CAP + 1), mandate_results=claims).is_allowed
        assert not shop.buy(user.pay(), mandate_results=claims).is_allowed
        assert shop.spent(user) == 0

    def test_still_has_to_answer_for_the_rest(self, open_shop: Any) -> None:
        user = User()
        shop = open_shop(user.trust)
        decision = shop.buy(user.pay(), mandate_results=())
        assert blocked_by(decision) == {"mandate.not_expired": UNKNOWN}
        assert shop.spent(user) == 0

    def test_a_bare_function_is_not_trust(self, open_shop: Any) -> None:
        with pytest.raises(TypeError, match="TrustedIssuers"):
            open_shop(lambda _token: key())

    def test_a_policy_that_skips_a_check_does_not_start(
        self, tmp_path: Path
    ) -> None:
        source = Path(__file__).resolve().parents[2] / "pramana/policies/rbi-in.yaml"
        text = source.read_text(encoding="utf-8").replace(
            "id: chain.nonce_fresh", "id: chain.something_else"
        )
        policy = tmp_path / "policy.yaml"
        policy.write_text(text, encoding="utf-8")
        with pytest.raises(ValueError, match=r"chain\.nonce_fresh"):
            Ap2Gate(
                Kernel(load_policy(policy)),
                state=SqliteState(tmp_path / "s.db"),
                trust=User().trust,
            )

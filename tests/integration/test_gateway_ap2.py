"""The keyed routes over HTTP: who may ask, and what a signed payment gets them.

Real keys, signatures and stores. The requests a stranger sends come first.
"""

from __future__ import annotations

import json
import logging
from collections.abc import Iterator
from concurrent.futures import ThreadPoolExecutor
from datetime import UTC, datetime, timedelta
from pathlib import Path
from typing import Any

import pytest
from cryptography.hazmat.primitives.serialization import Encoding
from fastapi.testclient import TestClient

from pramana.adapters.ap2 import Presentation
from pramana.adapters.ap2_gate import Ap2Gate
from pramana.adapters.ap2_trust import TrustedIssuers
from pramana.gateway import app as gateway
from pramana.gateway.clients import ClientConfigError, key_digest, new_key
from pramana.kernel.gate import Kernel
from pramana.kernel.ledger.chain_log import EvidenceLedger, MemoryStore
from pramana.kernel.state import SqliteState, StateUnavailableError
from pramana.kernel.verify.policy import builtin_policy
from tests.keys import registry
from tests.unit.test_ap2_gate import AUD, CAP, SHOP, User
from tests.unit.test_ap2_trust import Party

DECIDE, CANCEL, EVALUATE = "/v1/ap2/decide", "/v1/ap2/cancel", "/v1/evaluate"
KEYED = (DECIDE, CANCEL, EVALUATE)


def reported(ident: str, source: str, status: str = "satisfied") -> dict[str, Any]:
    return {"id": ident, "status": status, "source": source, "detail": "checked"}


def order(presentation: Presentation, **changes: Any) -> dict[str, Any]:
    now = datetime.now(UTC)
    return {
        "token": presentation.token,
        "nonce": presentation.expected_nonce,
        "facts": {
            "category": "groceries",
            "afa_performed": False,
            "afa_at_registration": True,
            "pre_debit_notice_at": (now - timedelta(hours=30)).isoformat(),
            "execution_at": now.isoformat(),
            "mandate_valid_from": (now - timedelta(days=30)).isoformat(),
            "mandate_valid_until": (now + timedelta(days=30)).isoformat(),
        },
        "mandate_obligations": [reported("mandate.not_expired", "mandate")],
        "merchant_obligations": [reported("merchant.category_allowed", "merchant")],
    } | changes


class Site:
    def __init__(self, folder: Path) -> None:
        self.user = User()
        self.state = SqliteState(folder / "state.sqlite", timeout_s=30)
        self.ledger = EvidenceLedger(MemoryStore())
        kernel = Kernel(builtin_policy(), ledger=self.ledger)
        clients, self.headers = registry(shop=AUD, other="https://other.example")
        gate = Ap2Gate(kernel, state=self.state, trust=self.user.trust)
        self.http = TestClient(
            gateway.create_app(kernel, clients=clients, ap2=gate),
            raise_server_exceptions=False,
        )

    def post(self, path: str, body: Any, who: str = "shop") -> Any:
        return self.http.post(path, json=body, headers=self.headers[who])


@pytest.fixture
def site(tmp_path: Path) -> Site:
    return Site(tmp_path)


def blocking(response: Any) -> set[str]:
    return set(response.json()["blocking"])


class TestStrangers:
    @pytest.mark.parametrize("path", KEYED)
    @pytest.mark.parametrize(
        "value",
        [
            None, "", "Bearer", "Bearer ", "Bearer x", "Basic dXNlcjpwYXNz",
            "Bearer prm_" + "A" * 43, "Bearer prm_" + "A" * 100_000,
        ],
        ids=["none", "empty", "scheme", "blank", "short", "basic", "unknown", "huge"],
    )
    def test_no_valid_key_no_answer(
        self, site: Site, path: str, value: str | None
    ) -> None:
        headers = {} if value is None else {"authorization": value}
        body = order(site.user.pay())
        response = site.http.post(path, json=body, headers=headers)
        assert response.status_code == 401
        assert response.headers["www-authenticate"] == "Bearer"
        assert "decision" not in response.json()
        assert len(site.ledger) == 0

    def test_the_key_is_checked_before_the_body_is_read(self, site: Site) -> None:
        read = []

        def endless() -> Iterator[bytes]:
            for _ in range(3):
                read.append(1)
                yield b"{"

        for path in KEYED:
            assert site.http.post(path, content=b"not json").status_code == 401
            assert site.http.post(path, content=endless()).status_code == 401

    def test_two_authorization_headers_are_refused(self, site: Site) -> None:
        good = site.headers["shop"]["authorization"]
        for pair in ([good, "Bearer x"], ["Bearer x", good], [good, good]):
            headers = [("authorization", v) for v in pair]
            body = order(site.user.pay())
            assert site.http.post(DECIDE, json=body, headers=headers).status_code == 401

    def test_a_key_in_the_address_does_not_count(self, site: Site) -> None:
        key = site.headers["shop"]["authorization"].removeprefix("Bearer ")
        response = site.http.post(f"{DECIDE}?key={key}&authorization=Bearer%20{key}")
        assert response.status_code == 401

    def test_only_the_harmless_routes_are_open(self, site: Site) -> None:
        paths = site.http.get("/openapi.json").json()["paths"]
        found = {
            path for path, methods in paths.items() for m in methods.values()
            if not m.get("security")
        }
        assert found == {"/health", "/v1/policy"}
        assert set(paths) - found == set(KEYED)

    def test_a_gate_with_no_clients_refuses_everybody(self, tmp_path: Path) -> None:
        kernel = Kernel(builtin_policy())
        app = gateway.create_app(kernel, clients=gateway.ApiClients())
        _, headers = registry(shop=AUD)
        for path in KEYED:
            sent = TestClient(app).post(path, json={}, headers=headers["shop"])
            assert sent.status_code == 401


class TestSignedPayments:
    def test_an_honest_payment_is_allowed_and_held(self, site: Site) -> None:
        response = site.post(DECIDE, order(site.user.pay(100_000)))
        body = response.json()
        assert response.status_code == 200, body
        assert body["decision"] == response.headers["x-pramana-decision"] == "allow"
        assert body["payment"]["amount_paise"] == 100_000
        assert body["payment"]["currency"] == "INR"
        assert body["payment"]["payee"] == SHOP.model_dump(
            mode="json", exclude_none=True
        )
        assert body["ledger_sequence"] is not None

    def test_a_replay_is_refused_and_shows_nothing_to_pay(self, site: Site) -> None:
        body = order(site.user.pay())
        assert site.post(DECIDE, body).status_code == 200
        again = site.post(DECIDE, body)
        assert again.status_code == 403
        assert blocking(again) == {"chain.nonce_fresh"}
        assert again.json()["payment"] is again.json()["reservation"] is None

    def test_another_merchant_cannot_use_the_payment(self, site: Site) -> None:
        body = order(site.user.pay())
        stolen = site.post(DECIDE, body, who="other")
        assert stolen.status_code == 403
        assert "chain.verified" in blocking(stolen)
        # And trying did not spoil it for the merchant it was made for.
        assert site.post(DECIDE, body).status_code == 200

    def test_the_caller_cannot_name_an_audience_or_an_amount(self, site: Site) -> None:
        body = order(site.user.pay())
        assert site.post(DECIDE, body | {"audience": AUD}).status_code == 400
        for extra in ({"amount_paise": 1}, {"currency": "INR"}):
            changed = body | {"facts": body["facts"] | extra}
            assert site.post(DECIDE, changed).status_code == 400
        assert site.post(DECIDE, body).status_code == 200

    @pytest.mark.parametrize(
        "ident",
        ["chain.verified", "chain.nonce_fresh", "chain.disclosures_pinned",
         "mandate.budget", "mandate.payee_in_scope"],
    )
    def test_the_caller_cannot_answer_for_the_gate(
        self, site: Site, ident: str
    ) -> None:
        body = order(site.user.pay())
        body["mandate_obligations"].append(reported(ident, "mandate"))
        response = site.post(DECIDE, body)
        assert response.status_code == 400
        assert "decision" not in response.json()

    def test_results_must_be_filed_under_their_own_source(self, site: Site) -> None:
        body = order(site.user.pay())
        body["merchant_obligations"].append(reported("x.y", "protocol"))
        assert site.post(DECIDE, body).status_code == 400
        body["merchant_obligations"][-1] = reported("mandate.not_expired", "merchant")
        assert site.post(DECIDE, body).status_code == 400

    def test_a_check_that_was_not_reported_refuses(self, site: Site) -> None:
        response = site.post(DECIDE, order(site.user.pay(), mandate_obligations=[]))
        assert response.status_code == 403
        assert blocking(response) == {"mandate.not_expired"}

    def test_racing_payments_cannot_pass_the_cap(self, site: Site) -> None:
        bodies = [order(site.user.pay(CAP // 2)) for _ in range(6)]
        with ThreadPoolExecutor(6) as pool:
            codes = list(pool.map(lambda b: site.post(DECIDE, b).status_code, bodies))
        assert sorted(codes) == [200, 200, 403, 403, 403, 403]

    @pytest.mark.parametrize(
        "token",
        ["x", "~~", "a.b.c~", "\u0000", "é~~é", "~" * 60_000],
        ids=["text", "hops", "half", "nul", "accents", "long"],
    )
    def test_a_junk_token_is_a_refusal_not_a_crash(
        self, site: Site, token: str
    ) -> None:
        response = site.post(DECIDE, order(Presentation(token, AUD, "n")))
        assert response.status_code == 403
        assert "chain.verified" in blocking(response)

    @pytest.mark.parametrize("field", ["observed", "expected"])
    @pytest.mark.parametrize(
        "raw",
        ["1" + "0" * 30, "NaN", "Infinity", '"\\ud800"', '{"\\ud800": 1}',
         "[" * 900 + "]" * 900, "[" * 17 + "]" * 17],
        ids=["big", "nan", "inf", "surrogate", "key", "deep", "deeper"],
    )
    def test_a_value_that_cannot_be_recorded_does_not_spend_the_nonce(
        self, site: Site, raw: str, field: str
    ) -> None:
        good = order(site.user.pay())
        bad = json.loads(json.dumps(good))
        bad["mandate_obligations"][0][field] = "HERE"
        text = json.dumps(bad).replace('"HERE"', raw)
        headers = site.headers["shop"] | {"content-type": "application/json"}
        sent = site.http.post(DECIDE, content=text, headers=headers)
        assert sent.status_code == 400
        assert f"mandate_obligations.0.{field}" in sent.json()["detail"]
        assert "decision" not in sent.json()
        assert site.post(DECIDE, good).status_code == 200

    def test_ordinary_nested_values_are_kept(self, site: Site) -> None:
        body = order(site.user.pay())
        body["mandate_obligations"][0]["observed"] = {"a": [1, 2.5, None, {"b": "é"}]}
        assert site.post(DECIDE, body).status_code == 200

    def test_a_huge_request_is_dropped(self, site: Site) -> None:
        big = order(site.user.pay(), risk_context={"x": "y" * gateway.MAX_BODY_BYTES})
        response = site.post(DECIDE, big)
        assert response.status_code == 413
        assert "decision" not in response.json()

        def chunks() -> Iterator[bytes]:
            yield from (b"x" * 65_536 for _ in range(6))

        sent = site.http.post(DECIDE, content=chunks(), headers=site.headers["shop"])
        assert sent.status_code == 413

    def test_the_log_names_the_client_and_not_the_key(
        self, site: Site, caplog: pytest.LogCaptureFixture
    ) -> None:
        with caplog.at_level(logging.INFO, logger="pramana"):
            site.post(DECIDE, order(site.user.pay()))
        assert "client=shop" in caplog.text
        assert "prm_" not in caplog.text


class TestCancel:
    def test_cancelling_frees_the_budget_once(self, site: Site) -> None:
        held = site.post(DECIDE, order(site.user.pay(CAP))).json()["reservation"]
        assert site.post(DECIDE, order(site.user.pay(1))).status_code == 403
        assert site.post(CANCEL, {"reservation": held}).json() == {"released": True}
        assert site.post(CANCEL, {"reservation": held}).json() == {"released": False}
        assert site.post(DECIDE, order(site.user.pay(CAP))).status_code == 200

    def test_another_client_cannot_cancel_it(self, site: Site) -> None:
        held = site.post(DECIDE, order(site.user.pay(CAP))).json()["reservation"]
        stolen = site.post(CANCEL, {"reservation": held}, who="other")
        assert stolen.json() == {"released": False}
        assert site.post(DECIDE, order(site.user.pay(1))).status_code == 403
        assert site.post(CANCEL, {"reservation": held}).json() == {"released": True}

    def test_a_lost_answer_can_still_be_cancelled(self, site: Site) -> None:
        mine = "ab" * 16
        sent = site.post(DECIDE, order(site.user.pay(CAP), reservation=mine))
        assert sent.json()["reservation"] == mine
        assert site.post(CANCEL, {"reservation": mine}).json() == {"released": True}
        assert site.post(DECIDE, order(site.user.pay(CAP))).status_code == 200

    def test_a_refused_repeat_cannot_free_the_payment_it_repeats(
        self, site: Site
    ) -> None:
        body = order(site.user.pay(CAP))
        assert site.post(DECIDE, body | {"reservation": "a" * 32}).status_code == 200
        assert site.post(DECIDE, body | {"reservation": "b" * 32}).status_code == 403
        assert not site.post(CANCEL, {"reservation": "b" * 32}).json()["released"]
        assert site.post(DECIDE, order(site.user.pay(1))).status_code == 403

    def test_a_reservation_used_twice_refuses_and_keeps_the_first(
        self, site: Site
    ) -> None:
        for amount, code in ((CAP // 2, 200), (1, 403)):
            sent = site.post(
                DECIDE, order(site.user.pay(amount), reservation="c" * 32)
            )
            assert sent.status_code == code
        assert blocking(sent) == {"mandate.budget"}
        assert sent.json()["reservation"] is None
        assert site.post(CANCEL, {"reservation": "c" * 32}).json()["released"]

    @pytest.mark.parametrize("bad", ["", "%", "A" * 32, "0" * 31, None, 1])
    def test_a_bad_reservation_is_malformed(self, site: Site, bad: Any) -> None:
        assert site.post(CANCEL, {"reservation": bad}).status_code == 400

    def test_a_silent_store_says_the_hold_is_still_there(
        self, site: Site, monkeypatch: pytest.MonkeyPatch
    ) -> None:
        def broken(_self: object, _reservation: str) -> bool:
            raise StateUnavailableError("private detail")

        monkeypatch.setattr(SqliteState, "release", broken)
        response = site.post(CANCEL, {"reservation": "0" * 32})
        assert response.status_code == 503
        assert "still in place" in response.text
        assert "private detail" not in response.text


class TestRateLimit:
    def test_one_client_is_slowed_and_the_other_is_not(self, tmp_path: Path) -> None:
        clients, headers = registry(shop=AUD, other="https://other.example")
        ledger = EvidenceLedger(MemoryStore())
        app = gateway.create_app(
            Kernel(builtin_policy(), ledger=ledger), clients=clients, rate_per_minute=2
        )
        http = TestClient(app)
        for _ in range(5):
            assert http.post(EVALUATE, json={}).status_code == 401
        codes = [
            http.post(EVALUATE, json={}, headers=headers["shop"]) for _ in range(3)
        ]
        assert [r.status_code for r in codes] == [400, 400, 429]
        assert int(codes[-1].headers["retry-after"]) > 0
        assert "decision" not in codes[-1].json()
        other = http.post(EVALUATE, json={}, headers=headers["other"])
        assert other.status_code == 400

    @pytest.mark.parametrize("value", ["0", "-5", "many", "1.5"])
    def test_a_bad_limit_stops_the_start(
        self, value: str, tmp_path: Path, monkeypatch: pytest.MonkeyPatch
    ) -> None:
        monkeypatch.setenv("PRAMANA_LEDGER", str(tmp_path / "ledger.jsonl"))
        monkeypatch.setenv("PRAMANA_RATE_PER_MINUTE", value)
        with pytest.raises(ValueError):
            gateway.default_app()


class TestStartUp:
    @pytest.fixture(autouse=True)
    def _paths(self, tmp_path: Path, monkeypatch: pytest.MonkeyPatch) -> None:
        for name in (
            "PRAMANA_CLIENTS", "PRAMANA_ISSUERS", "PRAMANA_POLICY", "PRAMANA_CRLS",
            "PRAMANA_RATE_PER_MINUTE",
        ):
            monkeypatch.delenv(name, raising=False)
        monkeypatch.setenv("PRAMANA_LEDGER", str(tmp_path / "ledger.jsonl"))
        monkeypatch.setenv("PRAMANA_STATE", str(tmp_path / "state.sqlite"))

    def _clients(
        self, tmp_path: Path, monkeypatch: pytest.MonkeyPatch
    ) -> dict[str, str]:
        key, path = new_key(), tmp_path / "clients.json"
        entry = {"name": "shop", "audience": AUD, "key_sha256": [key_digest(key)]}
        path.write_text(json.dumps({"clients": [entry]}), encoding="utf-8")
        monkeypatch.setenv("PRAMANA_CLIENTS", str(path))
        return {"authorization": f"Bearer {key}"}

    def test_with_nothing_configured_it_is_closed(self) -> None:
        with TestClient(gateway.default_app()) as http:
            assert http.get("/health").status_code == 200
            assert {http.post(p, json={}).status_code for p in KEYED} == {401}

    def test_without_issuers_ap2_says_so(
        self, tmp_path: Path, monkeypatch: pytest.MonkeyPatch
    ) -> None:
        headers = self._clients(tmp_path, monkeypatch)
        with TestClient(gateway.default_app()) as http:
            for path, body in (
                (DECIDE, order(Presentation("x", AUD, "n"))),
                (CANCEL, {"reservation": "0" * 32}),
            ):
                response = http.post(path, json=body, headers=headers)
                assert response.status_code == 503
                assert response.json()["error"] == "not_configured"

    def test_a_full_deployment_survives_a_restart(
        self, tmp_path: Path, monkeypatch: pytest.MonkeyPatch
    ) -> None:
        headers, user = self._clients(tmp_path, monkeypatch), User()
        public = user.issuer.export_public(as_dict=True) | {"kid": "bank"}
        issuers = tmp_path / "issuers.json"
        issuers.write_text(json.dumps({"keys": [public]}), encoding="utf-8")
        monkeypatch.setenv("PRAMANA_ISSUERS", str(issuers))
        # .env.example leaves it empty, which must mean the default place.
        monkeypatch.setenv("PRAMANA_STATE", "")
        monkeypatch.chdir(tmp_path)
        body = order(user.pay())
        codes = []
        for _ in range(2):
            with TestClient(gateway.default_app()) as http:
                codes.append(http.post(DECIDE, json=body, headers=headers).status_code)
        assert codes == [200, 403]

    def test_a_missing_revocation_file_stops_the_start(
        self, tmp_path: Path, monkeypatch: pytest.MonkeyPatch
    ) -> None:
        roots = tmp_path / "roots.pem"
        roots.write_bytes(Party("Root", ca=True).cert.public_bytes(Encoding.PEM))
        monkeypatch.setenv("PRAMANA_ISSUERS", str(roots))
        gateway.default_app()
        monkeypatch.setenv("PRAMANA_CRLS", str(tmp_path / "missing.pem"))
        with pytest.raises(ValueError, match="revocation lists"):
            gateway.default_app()

    @pytest.mark.parametrize(
        "address",
        [
            "host=db.internal dbname=pramana password=hidden",
            "PostgreSQL://gate:hidden@db.internal/pramana",
            "postgresql+psycopg://gate:hidden@db.internal/pramana",
            " postgresql://gate:hidden@db.internal/pramana",
            "mysql://gate:hidden@db.internal/pramana",
        ],
        ids=["keywords", "capitals", "driver", "space", "other"],
    )
    def test_an_address_never_becomes_a_local_file(
        self, address: str, tmp_path: Path, monkeypatch: pytest.MonkeyPatch
    ) -> None:
        roots, empty = tmp_path / "roots.pem", tmp_path / "empty"
        roots.write_bytes(Party("Root", ca=True).cert.public_bytes(Encoding.PEM))
        empty.mkdir()
        monkeypatch.chdir(empty)
        monkeypatch.setenv("PRAMANA_ISSUERS", str(roots))
        monkeypatch.setenv("PRAMANA_STATE", address)
        with pytest.raises(ValueError, match="PRAMANA_STATE") as caught:
            gateway.default_app()
        assert "hidden" not in str(caught.value)
        assert not list(empty.iterdir())

    def test_an_unreachable_shared_store_stops_the_start(
        self, tmp_path: Path, monkeypatch: pytest.MonkeyPatch
    ) -> None:
        roots = tmp_path / "roots.pem"
        roots.write_bytes(Party("Root", ca=True).cert.public_bytes(Encoding.PEM))
        monkeypatch.setenv("PRAMANA_ISSUERS", str(roots))
        monkeypatch.setenv("PRAMANA_STATE", "postgresql://gate:hidden@127.0.0.1:1/x")
        with pytest.raises(StateUnavailableError) as caught:
            gateway.default_app()
        assert "hidden" not in str(caught.value)

    @pytest.mark.parametrize("name", ["PRAMANA_CLIENTS", "PRAMANA_ISSUERS"])
    def test_a_named_file_that_is_missing_stops_the_start(
        self, name: str, tmp_path: Path, monkeypatch: pytest.MonkeyPatch
    ) -> None:
        monkeypatch.setenv(name, str(tmp_path / "missing"))
        with pytest.raises((ClientConfigError, ValueError)):
            gateway.default_app()


class TestLoadingIssuers:
    def test_reads_pem_roots(self, tmp_path: Path) -> None:
        root = Party("Root", ca=True)
        path = tmp_path / "roots.pem"
        path.write_bytes(root.cert.public_bytes(Encoding.PEM))
        assert TrustedIssuers.load(path)._roots == (root.cert,)

    @pytest.mark.parametrize(
        "text",
        ["", "{}", "[]", '{"keys": []}', '{"keys": [{}]}', '{"keys": [{"kid": "a"}]}',
         "-----BEGIN CERTIFICATE-----\nnope\n-----END CERTIFICATE-----"],
    )
    def test_unusable_files_are_refused(self, tmp_path: Path, text: str) -> None:
        path = tmp_path / "issuers"
        path.write_text(text, encoding="utf-8")
        with pytest.raises(ValueError):
            TrustedIssuers.load(path)

    def test_private_shared_secret_and_repeated_keys_are_refused(
        self, tmp_path: Path
    ) -> None:
        key = User().issuer
        public = key.export_public(as_dict=True)
        private = key.export(as_dict=True)
        path = tmp_path / "issuers.json"
        for keys in (
            [private | {"kid": "a"}],
            [{"kty": "oct", "k": "c2VjcmV0", "kid": "a"}],
            [public | {"kid": "a"}, public | {"kid": "a"}],
            [public | {"kid": ""}],
        ):
            path.write_text(json.dumps({"keys": keys}), encoding="utf-8")
            with pytest.raises(ValueError):
                TrustedIssuers.load(path)

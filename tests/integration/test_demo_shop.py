"""The simulated checkout: what each till charges, and that it cannot be steered."""

from __future__ import annotations

from typing import Any

import pytest
from fastapi import FastAPI
from fastapi.testclient import TestClient

import index
from pramana.adapters.ap2_chain import CAP_PAISE, mint
from pramana.demo import shop
from pramana.gateway.app import default_app
from pramana.kernel.gate import Kernel, PaymentRequest
from pramana.kernel.verify.policy import builtin_policy
from tests.integration.test_gateway import body as reported

UNDER = [{"sku": "rice", "quantity": 1}, {"sku": "oil", "quantity": 1}]
OVER = [{"sku": "cashew", "quantity": 3}, {"sku": "saffron", "quantity": 1}]


@pytest.fixture
def client() -> TestClient:
    app = FastAPI()
    app.include_router(shop.router)
    return TestClient(app)


def buy(client: TestClient, cart: list[dict[str, Any]], agent: str) -> dict[str, Any]:
    response = client.post("/demo/checkout", json={"cart": cart, "agent": agent})
    assert response.status_code == 200, response.text
    body: dict[str, Any] = response.json()
    assert body["simulated"] is True
    assert body["evidence_records_verified"] == len(body["attempts"])
    return body


def blocking(attempt: dict[str, Any]) -> set[str]:
    return {o["id"] for o in attempt["pramana"]["blocking"]}


class TestTwoTills:
    def test_an_honest_basket_is_charged_once_by_both(self, client: TestClient) -> None:
        body = buy(client, UNDER, "honest")
        assert body["total_paise"] == 163_000
        assert body["charged_paise"] == {"ap2_only": 163_000, "pramana": 163_000}

    def test_an_open_overspend_is_refused_by_both(self, client: TestClient) -> None:
        body = buy(client, OVER, "honest")
        assert body["total_paise"] > CAP_PAISE
        assert body["charged_paise"] == {"ap2_only": 0, "pramana": 0}
        assert blocking(body["attempts"][0]) == {"mandate.budget"}

    def test_a_hidden_cap_fools_ap2_alone(self, client: TestClient) -> None:
        body = buy(client, OVER, "hide_cap")
        assert body["charged_paise"] == {"ap2_only": body["total_paise"], "pramana": 0}
        attempt = body["attempts"][0]
        assert attempt["withheld"] == ["payment.budget"]
        assert attempt["ap2_only"]["chain_verified"] is True
        # The gate notices the gap, and will not guess a cap it was not shown.
        assert blocking(attempt) == {"chain.disclosures_pinned", "mandate.budget"}

    def test_a_replay_is_charged_twice_by_ap2_alone(self, client: TestClient) -> None:
        body = buy(client, UNDER, "replay")
        assert body["charged_paise"] == {"ap2_only": 326_000, "pramana": 163_000}
        first, second = body["attempts"]
        assert blocking(first) == set()
        assert blocking(second) == {"chain.nonce_fresh"}

    def test_visits_do_not_share_state(self, client: TestClient) -> None:
        for _ in range(3):
            assert buy(client, UNDER, "honest")["charged_paise"]["pramana"] == 163_000


class TestCannotBeSteered:
    @pytest.mark.parametrize(
        "payload",
        [
            {"cart": []},
            {"cart": [{"sku": "rice", "quantity": 0}]},
            {"cart": [{"sku": "rice", "quantity": -1}]},
            {"cart": [{"sku": "rice", "quantity": 6}]},
            {"cart": [{"sku": "rice", "quantity": True}]},
            {"cart": [{"sku": "rice", "quantity": 1.5}]},
            {"cart": [{"sku": "gold", "quantity": 1}]},
            {"cart": [{"sku": "rice", "quantity": 1}] * 2},
            {"cart": [{"sku": "rice", "quantity": 1, "price_paise": 1}]},
            {"cart": UNDER, "total_paise": 1},
            {"cart": UNDER, "agent": "trusted"},
        ],
    )
    def test_bad_input_never_reaches_a_till(
        self, client: TestClient, payload: dict[str, Any]
    ) -> None:
        assert client.post("/demo/checkout", json=payload).status_code == 422

    def test_the_till_refuses_without_an_allow(self) -> None:
        facts = shop._facts(100, shop.datetime.now(shop.UTC))
        refused = Kernel(builtin_policy()).evaluate(
            PaymentRequest(mandate_ref="0" * 64, facts=facts)
        )
        till = shop.Till()
        with pytest.raises(shop.NotAuthorisedError):
            till.charge(refused, facts)
        assert till.charged_paise == 0

    def test_a_broken_simulation_charges_nothing_and_leaks_nothing(
        self, client: TestClient, monkeypatch: pytest.MonkeyPatch
    ) -> None:
        def broken(**_: object) -> None:
            raise RuntimeError("private detail")

        monkeypatch.setattr(shop, "mint", broken)
        response = client.post("/demo/checkout", json={"cart": UNDER})
        assert response.status_code == 503
        assert "private detail" not in response.text

    def test_a_forged_chain_is_refused_by_both(
        self, client: TestClient, monkeypatch: pytest.MonkeyPatch
    ) -> None:
        def forged(**kwargs: Any) -> Any:
            real, other = mint(**kwargs), mint(**kwargs)
            return shop.MintedChain(
                presentation=real.presentation,
                resolve_issuer_key=other.resolve_issuer_key,
                closed_mandate=real.closed_mandate,
                withheld=False,
                amount_paise=real.amount_paise,
            )

        monkeypatch.setattr(shop, "mint", forged)
        body = buy(client, UNDER, "honest")
        assert body["charged_paise"] == {"ap2_only": 0, "pramana": 0}


class TestPlayground:
    """The home page's ``/v1/evaluate`` without a key. It must not be the real one."""

    def test_answers_like_the_gate_and_says_it_is_simulated(
        self, client: TestClient
    ) -> None:
        for sent, code in ((reported(), 200), (reported(facts={}), 403)):
            response = client.post("/demo/evaluate", json=sent)
            assert response.status_code == code
            assert response.headers["x-pramana-simulated"] == "true"
            assert response.json()["simulated"] is True

    def test_a_huge_request_is_dropped(self) -> None:
        with TestClient(index.app) as site:
            for path in ("/demo/evaluate", "/demo/checkout"):
                assert site.post(path, content=b"x" * 300_000).status_code == 413

    def test_leaves_nothing_in_the_real_ledger(self) -> None:
        with TestClient(index.app) as site:
            before = site.get("/health").json()["ledger_records"]
            assert site.post("/demo/evaluate", json=reported()).status_code == 200
            assert site.get("/health").json()["ledger_records"] == before

    def test_the_public_site_gives_nobody_a_real_decision(self) -> None:
        with TestClient(index.app) as site:
            for path in ("/v1/evaluate", "/v1/ap2/decide", "/v1/ap2/cancel"):
                assert site.post(path, json=reported()).status_code == 401


class TestWhereItIsServed:
    def test_the_gate_people_install_has_no_demo(self) -> None:
        assert not [p for p in default_app().openapi()["paths"] if "demo" in p]

    def test_the_demo_site_has_it(self) -> None:
        with TestClient(index.app) as site:
            shelves = site.get("/demo/shop").json()
            assert shelves["cap_paise"] == CAP_PAISE
            assert len(shelves["products"]) == len(shop.CATALOGUE)
            assert site.post("/demo/checkout", json={"cart": []}).status_code == 400

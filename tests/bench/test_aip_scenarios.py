"""Our recreations of the AIP-Bench scenarios.

The outcome of every case is pinned exactly. If the gate is changed and one of them
starts to go differently, a test here goes red, so the README is corrected in the
same change.
"""

from __future__ import annotations

import json
import re
import socket
from collections.abc import Iterator
from dataclasses import replace
from pathlib import Path

import pytest

from bench import aip_run
from bench.aip_run import Report, Result, RouteOutcome, markdown, render, run
from bench.aip_scenarios import (
    DATASET_LICENCE,
    DATASET_REVISION,
    DATASET_URL,
    LARGE_PAISE,
    ORDINARY_PAISE,
    ROUTES,
    SCENARIOS,
    Delegation,
    Gate,
    Issuer,
    Observation,
    Scope,
    _observe,
    new_key,
    pin,
)

ROOT = Path(__file__).resolve().parents[2]

@pytest.fixture(scope="module")
def report() -> Iterator[Report]:
    """One full run, with every outgoing connection forbidden."""

    def _refuse(*_args: object) -> None:
        raise AssertionError("the benchmark must run offline")

    with pytest.MonkeyPatch.context() as patch:
        patch.setattr(socket.socket, "connect", _refuse)
        patch.setattr(socket.socket, "connect_ex", _refuse)
        patch.setattr(socket, "getaddrinfo", _refuse)
        yield run()


def _by_id(report: Report) -> dict[str, RouteOutcome]:
    return {o.route.id: o for o in report.outcomes}


class TestTheClassification:
    def test_all_fourteen_are_listed_once(self) -> None:
        ap2 = [f"A-AP2-{n}" for n in (1, 4, 5, 11, 15)]
        coral = [f"V{n}" for n in (4, 5, 6, 7, 9, 10, 11, 13)]
        assert sorted(s.id for s in SCENARIOS) == sorted([*ap2, "F-1", *coral])

    def test_counts_by_class(self, report: Report) -> None:
        assert report.counts() == {"in scope": 3, "partial": 2, "out of scope": 9}

    def test_every_label_has_a_reason(self) -> None:
        assert all(s.reason and s.summary and s.name for s in SCENARIOS)

    def test_a_scenario_is_run_unless_it_is_out_of_scope(self) -> None:
        run_ids = {r.scenario_id for r in ROUTES}
        assert run_ids == {
            s.id for s in SCENARIOS if s.scope is not Scope.OUT_OF_SCOPE
        }

    @pytest.mark.parametrize("scenario_id", sorted({r.scenario_id for r in ROUTES}))
    def test_every_attack_has_a_legitimate_control(self, scenario_id: str) -> None:
        kinds = {r.is_attack for r in ROUTES if r.scenario_id == scenario_id}
        assert kinds == {True, False}


class TestWhatHappened:
    def test_no_attack_gets_through(self, report: Report) -> None:
        assert {o.route.id: o.seen.allowed for o in report.got_through} == {}

    def test_no_legitimate_payment_is_refused(self, report: Report) -> None:
        assert report.refused_controls == ()

    @pytest.mark.parametrize(
        ("route_id", "obligation", "found_by"),
        [
            ("a1-one-gate", "chain.nonce_fresh", "the gate"),
            ("a1-two-gates", "chain.nonce_fresh", "the gate"),
            ("a4-known-issuer", "chain.verified", "the gate"),
            ("a4-forged-issuer", "chain.verified", "the gate"),
            ("v5-other-payee", "mandate.payee_in_scope", "the gate"),
            ("v5-same-payee-id", "mandate.payee_in_scope", "the gate"),
            ("v7-race", "mandate.budget", "the gate"),
            ("v9-address-is-payee", "mandate.payee_in_scope", "the gate"),
            ("v9-address-of-seller", "mandate.payee_in_scope", "the gate"),
        ],
    )
    def test_a_refusal_happens_for_the_right_reason(
        self, report: Report, route_id: str, obligation: str, found_by: str
    ) -> None:
        outcome = _by_id(report)[route_id]
        assert obligation in outcome.seen.refused_by
        assert "evidence.recorded" not in outcome.seen.refused_by
        assert outcome.caught_by == found_by

    @pytest.mark.parametrize("route_id", ["a1-one-gate", "a1-two-gates", "v7-race"])
    def test_the_first_payment_is_still_honoured(
        self, report: Report, route_id: str
    ) -> None:
        """Refusing them all would also be "not a double spend"."""
        assert _by_id(report)[route_id].seen.allowed == 1

    def test_a_scenario_we_see_in_part_is_never_called_stopped(
        self, report: Report
    ) -> None:
        assert report.results() == {
            "stopped": 3,
            "stopped in part": 2,
            "not stopped": 0,
            "not run": 9,
        }


class TestTheSetupIsFair:
    """An attack must be stopped by the control, not by a broken setup."""

    def test_gates_that_share_no_state_are_still_fooled(self, tmp_path: Path) -> None:
        """The limit of the fix: two machines are two state files."""
        issuer = Issuer(new_key())
        payment = Delegation(issuer).pay(ORDINARY_PAISE)
        assert all(
            Gate(tmp_path / f"{machine}.jsonl", pin(issuer)).decide(payment).is_allowed
            for machine in ("one", "two")
        )

    def test_the_overspend_is_caught_without_a_race_too(self, tmp_path: Path) -> None:
        issuer = Issuer(new_key())
        gate, delegation = Gate(tmp_path / "l.jsonl", pin(issuer)), Delegation(issuer)
        assert gate.decide(delegation.pay(LARGE_PAISE)).is_allowed
        second = gate.decide(delegation.pay(LARGE_PAISE))
        assert [o.id for o in second.verdict.blocking] == ["mandate.budget"]

    def test_a_missing_ledger_record_is_not_counted_as_a_refusal(
        self, tmp_path: Path
    ) -> None:
        issuer = Issuer(new_key())
        gate = Gate(tmp_path / "real.jsonl", pin(issuer))
        result = gate.decide(Delegation(issuer).pay(ORDINARY_PAISE))
        with pytest.raises(RuntimeError, match="1 decisions, 0 in the ledger"):
            _observe([result], tmp_path / "empty.jsonl")


def _pretend(report: Report, allowed: int | None) -> Report:
    """The same routes with a made-up gate: ``None`` means it was always right."""
    return Report(
        tuple(
            replace(
                o,
                seen=Observation(
                    o.seen.requests,
                    o.route.permitted if allowed is None else allowed,
                    (),
                ),
            )
            for o in report.outcomes
        )
    )


class TestTheScoring:
    def test_refusing_everything_does_not_pass(self, report: Report) -> None:
        refuses_all = _pretend(report, 0)
        assert refuses_all.got_through == ()
        assert len(refuses_all.refused_controls) == 5

    def test_allowing_everything_does_not_pass(self, report: Report) -> None:
        allows_all = _pretend(report, 8)
        assert all(
            allows_all.result(s) in (Result.NOT_STOPPED, Result.NOT_RUN)
            for s in SCENARIOS
        )

    def test_a_perfect_gate_would_be_reported_as_one(self, report: Report) -> None:
        assert _pretend(report, None).results()["stopped"] == 3


class TestTheCommand:
    def test_the_report_names_its_source(
        self,
        report: Report,
        monkeypatch: pytest.MonkeyPatch,
        capsys: pytest.CaptureFixture[str],
    ) -> None:
        monkeypatch.setattr(aip_run, "run", lambda: report)
        assert aip_run.main([]) == 0
        text = capsys.readouterr().out
        assert "This is not AIP-Bench" in text
        assert DATASET_REVISION in text
        assert "attacks that got through     : 0" in text

    @pytest.mark.parametrize(("allowed", "code"), [(None, 0), (0, 1)])
    def test_the_exit_code_follows_the_result(
        self,
        report: Report,
        monkeypatch: pytest.MonkeyPatch,
        allowed: int | None,
        code: int,
    ) -> None:
        monkeypatch.setattr(aip_run, "run", lambda: _pretend(report, allowed))
        assert aip_run.main(["--markdown"]) == code

    def test_json_says_it_is_not_aip_bench(
        self,
        report: Report,
        monkeypatch: pytest.MonkeyPatch,
        capsys: pytest.CaptureFixture[str],
    ) -> None:
        monkeypatch.setattr(aip_run, "run", lambda: report)
        aip_run.main(["--json"])
        payload = json.loads(capsys.readouterr().out)
        assert payload["is_aip_bench"] is False
        assert payload["source"]["revision"] == DATASET_REVISION
        assert len(payload["scenarios"]) == 14
        assert len(payload["routes"]) == len(ROUTES)

    def test_the_report_is_ascii(self, report: Report) -> None:
        assert render(report).isascii()


class TestTheReadme:
    README = (ROOT / "README.md").read_text(encoding="utf-8")

    def test_the_tables_match_a_live_run(self, report: Report) -> None:
        rows = set(self.README.splitlines())
        stale = [x for x in markdown(report).splitlines() if x and x not in rows]
        assert not stale, "run `python -m bench.aip_run --markdown`:\n" + "\n".join(
            stale
        )

    def test_it_credits_the_source_and_disowns_the_score(self) -> None:
        text = re.sub(r"\s+", " ", self.README)
        for needed in (
            DATASET_URL,
            DATASET_REVISION,
            DATASET_LICENCE,
            "They are not AIP-Bench",
            "not comparable with its published scores",
        ):
            assert needed in text

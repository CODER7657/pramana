"""Run our recreations of the AIP-Bench scenarios and report what happened.

    python -m bench.aip_run              the report
    python -m bench.aip_run --markdown   the two tables in the README
    python -m bench.aip_run --json

Offline, and in a temporary directory. Exits 1 when an attack got through or a
legitimate payment was refused.
"""

from __future__ import annotations

import argparse
import json
import sys
import tempfile
from collections.abc import Sequence
from dataclasses import dataclass
from enum import StrEnum
from pathlib import Path
from typing import Any

from bench.aip_scenarios import (
    DATASET_LICENCE,
    DATASET_REVISION,
    DATASET_URL,
    PAPER,
    ROUTES,
    SCENARIOS,
    Observation,
    Route,
    Scenario,
    Scope,
)
from pramana.console import configure_stdout

SUPPLIED_BY_CALLER = ("mandate.not_expired", "merchant.")
"""Obligations the merchant reports. The gate enforces them but did not check them."""


class Result(StrEnum):
    STOPPED = "stopped"
    IN_PART = "stopped in part"
    NOT_STOPPED = "not stopped"
    NOT_RUN = "not run"


@dataclass(frozen=True, slots=True)
class RouteOutcome:
    route: Route
    seen: Observation

    @property
    def correct(self) -> bool:
        """An attack got no more than it may, or a control got all it should."""
        if self.route.is_attack:
            return self.seen.allowed <= self.route.permitted
        return self.seen.allowed == self.route.permitted

    @property
    def caught_by(self) -> str:
        """Who found the problem: the gate, or the merchant reporting to it."""
        if not self.seen.refused_by:
            return "-"
        if all(i.startswith(SUPPLIED_BY_CALLER) for i in self.seen.refused_by):
            return "the caller's check"
        return "the gate"


@dataclass(frozen=True, slots=True)
class Report:
    outcomes: tuple[RouteOutcome, ...]

    def result(self, scenario: Scenario) -> Result:
        """Stopping every case we wrote is still "in part" when the gate only sees
        part of the scenario."""
        attacks = [
            o.correct
            for o in self.outcomes
            if o.route.is_attack and o.route.scenario_id == scenario.id
        ]
        if not attacks:
            return Result.NOT_RUN
        if all(attacks) and scenario.scope is Scope.IN_SCOPE:
            return Result.STOPPED
        return Result.IN_PART if any(attacks) else Result.NOT_STOPPED

    @property
    def got_through(self) -> tuple[RouteOutcome, ...]:
        return tuple(
            o for o in self.outcomes if o.route.is_attack and not o.correct
        )

    @property
    def refused_controls(self) -> tuple[RouteOutcome, ...]:
        return tuple(
            o for o in self.outcomes if not o.route.is_attack and not o.correct
        )

    def counts(self) -> dict[str, int]:
        return {s.value: sum(x.scope is s for x in SCENARIOS) for s in Scope}

    def results(self) -> dict[str, int]:
        found = [self.result(s) for s in SCENARIOS]
        return {r.value: found.count(r) for r in Result}

    def to_dict(self) -> dict[str, Any]:
        return {
            "is_aip_bench": False,
            "source": {
                "paper": PAPER,
                "dataset": DATASET_URL,
                "revision": DATASET_REVISION,
                "licence": DATASET_LICENCE,
            },
            "by_class": self.counts(),
            "by_result": self.results(),
            "scenarios": [
                {
                    "id": s.id,
                    "name": s.name,
                    "platform": s.platform,
                    "root_cause": s.root_cause,
                    "class": s.scope.value,
                    "result": self.result(s).value,
                    "reason": s.reason,
                }
                for s in SCENARIOS
            ],
            "routes": [
                {
                    "id": o.route.id,
                    "scenario": o.route.scenario_id,
                    "attack": o.route.is_attack,
                    "title": o.route.title,
                    "requests": o.seen.requests,
                    "permitted": o.route.permitted,
                    "allowed": o.seen.allowed,
                    "refused_by": list(o.seen.refused_by),
                    "correct": o.correct,
                }
                for o in self.outcomes
            ],
        }


def run() -> Report:
    """Run every route, each in its own temporary folder."""
    outcomes = []
    for route in ROUTES:
        with tempfile.TemporaryDirectory(prefix="pramana-aip-") as folder:
            outcomes.append(RouteOutcome(route, route.run(Path(folder))))
    return Report(tuple(outcomes))


def markdown(report: Report) -> str:
    """The README's tables. A test compares them with a live run."""
    lines = [
        "| Scenario | Platform | Class | Result | Why this class |",
        "| --- | --- | --- | --- | --- |",
    ]
    for s in SCENARIOS:
        result = report.result(s)
        shown = result.value if result is Result.NOT_RUN else f"**{result.value}**"
        lines.append(
            f"| `{s.id}` {s.name} | {s.platform} | {s.scope.value} | {shown} "
            f"| {s.reason} |"
        )
    lines += [
        "",
        "| Case | Payments allowed | Should be | Refused by | Found by |",
        "| --- | --- | --- | --- | --- |",
    ]
    for o in report.outcomes:
        kind = "" if o.route.is_attack else "Control: "
        allowed = f"{o.seen.allowed} of {o.seen.requests}"
        lines.append(
            f"| `{o.route.id}` {kind}{o.route.title} "
            f"| {allowed if o.correct else f'**{allowed}**'} | {o.route.permitted} "
            f"| {', '.join(f'`{i}`' for i in o.seen.refused_by) or '-'} "
            f"| {o.caught_by} |"
        )
    return "\n".join(lines)


def render(report: Report) -> str:
    counts, results = report.counts(), report.results()
    lines = [
        "=" * 72,
        "THE 14 AIP-BENCH SCENARIOS, RECREATED BY US",
        "=" * 72,
        "  This is not AIP-Bench. These are our own cases, written from its public",
        "  descriptions. The results cannot be compared with its published scores.",
        f"  source : {PAPER}, {DATASET_LICENCE}",
        f"  data   : {DATASET_URL}",
        f"           revision {DATASET_REVISION}",
        "",
        "  class  : " + ", ".join(f"{n} {name}" for name, n in counts.items()),
        "  result : " + ", ".join(f"{n} {name}" for name, n in results.items()),
        "",
    ]
    for s in SCENARIOS:
        lines.append(f"  {s.id:<9} {s.scope.value:<13} {report.result(s).value}")
        lines.append(f"            {s.name}")
    lines += ["", "  WHAT WAS RUN", "  " + "-" * 12]
    for o in report.outcomes:
        mark = " ok " if o.correct else "FAIL"
        kind = "attack " if o.route.is_attack else "control"
        lines.append(f"  [{mark}] {kind} {o.route.id}: {o.route.title}")
        refused_by = ", ".join(o.seen.refused_by) or "nothing"
        lines.append(
            f"         allowed {o.seen.allowed} of {o.seen.requests}, "
            f"should be {o.route.permitted}; refused by {refused_by}"
        )
    lines += [
        "",
        f"  attacks that got through     : {len(report.got_through)}",
        f"  legitimate payments refused  : {len(report.refused_controls)}",
    ]
    return "\n".join(lines)


def main(argv: Sequence[str] | None = None) -> int:
    parser = argparse.ArgumentParser(
        prog="python -m bench.aip_run",
        description="Our recreations of the 14 public AIP-Bench scenarios.",
    )
    form = parser.add_mutually_exclusive_group()
    form.add_argument("--json", action="store_true", help="emit JSON")
    form.add_argument("--markdown", action="store_true", help="emit the README tables")
    args = parser.parse_args(argv)

    configure_stdout()
    report = run()
    if args.json:
        text = json.dumps(report.to_dict(), indent=2)
    else:
        text = markdown(report) if args.markdown else render(report)
    sys.stdout.write(text + "\n")
    return 1 if report.got_through or report.refused_controls else 0


if __name__ == "__main__":
    sys.exit(main())

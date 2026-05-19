"""Risk scoring and report rendering.

Aggregates findings from every analyzer layer into a single :class:`Report`
with a 0-100 risk score and a coarse verdict (clean / review / high_risk).

The score is a heuristic over finding severities — it is **not** a definitive
security verdict. Every rendered report includes a disclaimer making this
explicit so users review findings rather than trust the number.
"""

from __future__ import annotations

import json
from collections.abc import Iterable
from dataclasses import dataclass, field
from enum import StrEnum
from pathlib import Path
from typing import TYPE_CHECKING

from rich.console import Console
from rich.padding import Padding
from rich.panel import Panel
from rich.rule import Rule as RichRule
from rich.table import Table
from rich.text import Text

from skillscan.core.finding import Finding, Severity, severity_rank

if TYPE_CHECKING:
    from skillscan.loader import Skill


class Verdict(StrEnum):
    CLEAN = "clean"
    REVIEW = "review"
    HIGH_RISK = "high_risk"


SEVERITY_WEIGHTS: dict[Severity, int] = {
    Severity.INFO: 0,
    Severity.LOW: 2,
    Severity.MEDIUM: 8,
    Severity.HIGH: 20,
    Severity.CRITICAL: 50,
}

# Any score >= HIGH_RISK_THRESHOLD, or any single critical finding, lands in
# high_risk. Any score in [REVIEW_THRESHOLD, HIGH_RISK_THRESHOLD) is "review".
# Score 0 with no findings is "clean".
REVIEW_THRESHOLD = 1
HIGH_RISK_THRESHOLD = 40
MAX_SCORE = 100

DISCLAIMER = (
    "Heuristic static analysis — not a definitive verdict. "
    "Review each finding in context; false positives are expected."
)


_VERDICT_LABEL: dict[Verdict, str] = {
    Verdict.CLEAN: "CLEAN",
    Verdict.REVIEW: "REVIEW",
    Verdict.HIGH_RISK: "HIGH RISK",
}

_VERDICT_STYLE: dict[Verdict, str] = {
    Verdict.CLEAN: "bold green",
    Verdict.REVIEW: "bold yellow",
    Verdict.HIGH_RISK: "bold red",
}

_SEVERITY_STYLE: dict[Severity, str] = {
    Severity.CRITICAL: "bold red",
    Severity.HIGH: "red",
    Severity.MEDIUM: "yellow",
    Severity.LOW: "cyan",
    Severity.INFO: "dim white",
}


def compute_score(findings: Iterable[Finding]) -> int:
    """Sum severity weights, capped at :data:`MAX_SCORE`."""
    total = sum(SEVERITY_WEIGHTS[f.severity] for f in findings)
    return min(MAX_SCORE, total)


def compute_verdict(score: int, findings: Iterable[Finding]) -> Verdict:
    """Map (score, findings) to a Verdict.

    A single critical finding alone is enough to mark the skill high_risk,
    even if the weighted score happens to fall below the threshold (it cannot,
    given current weights, but the rule is stated for stability).
    """
    finding_list = list(findings)
    if any(f.severity is Severity.CRITICAL for f in finding_list):
        return Verdict.HIGH_RISK
    if score >= HIGH_RISK_THRESHOLD:
        return Verdict.HIGH_RISK
    if score >= REVIEW_THRESHOLD or finding_list:
        return Verdict.REVIEW
    return Verdict.CLEAN


def _count_by_severity(findings: Iterable[Finding]) -> dict[Severity, int]:
    counts: dict[Severity, int] = dict.fromkeys(Severity, 0)
    for f in findings:
        counts[f.severity] += 1
    return counts


def _sort_key(f: Finding) -> tuple:
    return (
        -severity_rank(f.severity),
        f.layer,
        str(f.path),
        f.line,
        f.column,
        f.rule_id,
    )


@dataclass(frozen=True)
class Report:
    skill_root: Path
    skill_source: Path
    skill_name: str | None
    files_scanned: int
    findings: tuple[Finding, ...]
    score: int
    verdict: Verdict
    severity_counts: dict[Severity, int] = field(default_factory=dict)

    @classmethod
    def build(cls, skill: Skill, findings: Iterable[Finding]) -> Report:
        sorted_findings = tuple(sorted(findings, key=_sort_key))
        score = compute_score(sorted_findings)
        verdict = compute_verdict(score, sorted_findings)
        name = skill.metadata.get("name") if isinstance(skill.metadata, dict) else None
        return cls(
            skill_root=skill.root,
            skill_source=skill.source,
            skill_name=name if isinstance(name, str) else None,
            files_scanned=len(skill.files),
            findings=sorted_findings,
            score=score,
            verdict=verdict,
            severity_counts=_count_by_severity(sorted_findings),
        )

    def to_dict(self) -> dict:
        return {
            "schema_version": 1,
            "skill": {
                "name": self.skill_name,
                "root": str(self.skill_root),
                "source": str(self.skill_source),
                "files_scanned": self.files_scanned,
            },
            "score": self.score,
            "verdict": self.verdict.value,
            "disclaimer": DISCLAIMER,
            "severity_counts": {s.value: self.severity_counts.get(s, 0) for s in Severity},
            "findings": [_finding_to_dict(f) for f in self.findings],
        }


def _finding_to_dict(f: Finding) -> dict:
    return {
        "rule_id": f.rule_id,
        "layer": f.layer,
        "severity": f.severity.value,
        "category": f.category,
        "name": f.name,
        "location": {
            "path": str(f.path),
            "line": f.line,
            "column": f.column,
        },
        "snippet": f.snippet,
        "match": f.match,
        "description": f.description,
        "recommendation": f.recommendation,
    }


def render_json(report: Report) -> str:
    """Serialize the report to a JSON string with stable key ordering."""
    return json.dumps(report.to_dict(), indent=2, ensure_ascii=False)


def render_text(report: Report, console: Console | None = None) -> None:
    """Render the report to a terminal using rich."""
    console = console or Console()

    header = _build_header(report)
    console.print(header)

    if not report.findings:
        console.print(
            Padding(
                Text("No findings.", style="green"),
                (0, 0, 1, 0),
            )
        )
        console.print(Text(DISCLAIMER, style="dim italic"))
        return

    console.print(RichRule(style="dim"))
    console.print(_build_summary_table(report))
    console.print(RichRule(style="dim"))

    for f in report.findings:
        console.print(_build_finding_panel(f))

    console.print(Text(DISCLAIMER, style="dim italic"))


def _build_header(report: Report) -> Panel:
    verdict_text = Text(
        _VERDICT_LABEL[report.verdict],
        style=_VERDICT_STYLE[report.verdict],
    )
    score_text = Text(f"  score {report.score}/100", style="bold")

    title = Text.assemble(verdict_text, score_text)

    body = Text()
    if report.skill_name:
        body.append("skill: ", style="dim")
        body.append(f"{report.skill_name}\n", style="bold")
    body.append("path:  ", style="dim")
    body.append(f"{report.skill_root}\n")
    body.append("files: ", style="dim")
    body.append(f"{report.files_scanned} scanned, {len(report.findings)} findings")

    return Panel(
        body,
        title=title,
        border_style=_VERDICT_STYLE[report.verdict],
        padding=(1, 2),
    )


def _build_summary_table(report: Report) -> Table:
    table = Table(
        title="Severity breakdown",
        title_style="bold",
        show_header=True,
        header_style="bold",
        expand=False,
    )
    table.add_column("Severity", justify="left")
    table.add_column("Count", justify="right")
    for sev in (Severity.CRITICAL, Severity.HIGH, Severity.MEDIUM, Severity.LOW, Severity.INFO):
        count = report.severity_counts.get(sev, 0)
        style = _SEVERITY_STYLE[sev] if count else "dim"
        table.add_row(
            Text(sev.value.upper(), style=style),
            Text(str(count), style=style),
        )
    return table


def _build_finding_panel(f: Finding) -> Panel:
    sev_style = _SEVERITY_STYLE[f.severity]
    title = Text.assemble(
        (f"{f.severity.value.upper():<8}", sev_style),
        (f" L{f.layer}  ", "dim"),
        (f.rule_id, "bold"),
        ("  ", ""),
        (f.name, ""),
    )

    body = Text()
    body.append("location: ", style="dim")
    body.append(f"{f.path}:{f.line}:{f.column}\n")
    body.append("category: ", style="dim")
    body.append(f"{f.category}\n")
    body.append("snippet:  ", style="dim")
    body.append(f"{f.snippet}\n", style="white")
    body.append("why:      ", style="dim")
    body.append(f"{f.description}\n")
    body.append("fix:      ", style="dim")
    body.append(f.recommendation, style="green")

    return Panel(body, title=title, border_style=sev_style, padding=(0, 1))

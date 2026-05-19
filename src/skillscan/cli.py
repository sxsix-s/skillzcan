from __future__ import annotations

from pathlib import Path

import typer

from skillscan.analyzers.patterns import RuleEngine
from skillscan.core.finding import Finding, Severity, severity_rank
from skillscan.loader import Skill

app = typer.Typer(
    name="skillscan",
    help="Security analyzer for AI assistant skills.",
    no_args_is_help=True,
    add_completion=False,
)


_SEVERITY_STYLE: dict[Severity, dict[str, object]] = {
    Severity.CRITICAL: {"fg": typer.colors.RED, "bold": True},
    Severity.HIGH: {"fg": typer.colors.RED},
    Severity.MEDIUM: {"fg": typer.colors.YELLOW},
    Severity.LOW: {"fg": typer.colors.CYAN},
    Severity.INFO: {"fg": typer.colors.WHITE, "dim": True},
}


def _style_severity(sev: Severity) -> str:
    label = sev.value.upper().ljust(8)
    return typer.style(label, **_SEVERITY_STYLE[sev])


def _print_findings(findings: list[Finding]) -> None:
    if not findings:
        typer.secho("No findings.", fg=typer.colors.GREEN)
        return

    ordered = sorted(
        findings,
        key=lambda f: (
            -severity_rank(f.severity),
            str(f.path),
            f.line,
            f.column,
            f.rule_id,
        ),
    )
    for f in ordered:
        header = (
            f"{_style_severity(f.severity)} "
            f"{typer.style(f.rule_id, bold=True)}  "
            f"{f.path}:{f.line}:{f.column}"
        )
        typer.echo(header)
        typer.echo(f"  {f.snippet}")
        typer.echo(f"  > {f.recommendation}")

    counts: dict[Severity, int] = dict.fromkeys(Severity, 0)
    for f in findings:
        counts[f.severity] += 1
    typer.echo()
    typer.echo(
        f"{len(findings)} findings: "
        f"{counts[Severity.CRITICAL]} critical, "
        f"{counts[Severity.HIGH]} high, "
        f"{counts[Severity.MEDIUM]} medium, "
        f"{counts[Severity.LOW]} low, "
        f"{counts[Severity.INFO]} info"
    )


@app.command()
def scan(
    path: Path = typer.Argument(
        ...,
        exists=True,
        file_okay=True,
        dir_okay=True,
        readable=True,
        resolve_path=True,
        help="Path to the skill directory or .zip archive to analyze.",
    ),
) -> None:
    """Analyze a skill for security risks."""
    try:
        skill = Skill.load(path)
    except FileNotFoundError as e:
        typer.secho(f"error: {e}", err=True, fg=typer.colors.RED)
        raise typer.Exit(code=2) from e
    except ValueError as e:
        typer.secho(f"error: {e}", err=True, fg=typer.colors.RED)
        raise typer.Exit(code=2) from e

    try:
        findings = RuleEngine().scan_skill(skill)
        typer.echo(f"Scanned {len(skill.files)} files in {skill.root}")
        _print_findings(findings)
    finally:
        skill.close()


@app.command()
def version() -> None:
    """Print the SkillScan version."""
    from skillscan import __version__

    typer.echo(__version__)


if __name__ == "__main__":
    app()

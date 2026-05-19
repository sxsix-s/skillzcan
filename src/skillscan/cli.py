from __future__ import annotations

from enum import StrEnum
from pathlib import Path

import typer
from rich.console import Console

from skillscan.analyzers.patterns import RuleEngine
from skillscan.loader import Skill
from skillscan.report import Report, Verdict, render_json, render_text

app = typer.Typer(
    name="skillscan",
    help="Security analyzer for AI assistant skills.",
    no_args_is_help=True,
    add_completion=False,
)


class OutputFormat(StrEnum):
    TEXT = "text"
    JSON = "json"


_EXIT_FOR_VERDICT: dict[Verdict, int] = {
    Verdict.CLEAN: 0,
    Verdict.REVIEW: 0,
    Verdict.HIGH_RISK: 1,
}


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
    fmt: OutputFormat = typer.Option(
        OutputFormat.TEXT,
        "--format",
        "-f",
        help="Output format.",
        case_sensitive=False,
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
        report = Report.build(skill, findings)
    finally:
        skill.close()

    if fmt is OutputFormat.JSON:
        typer.echo(render_json(report))
    else:
        render_text(report, console=Console())

    raise typer.Exit(code=_EXIT_FOR_VERDICT[report.verdict])


@app.command()
def version() -> None:
    """Print the SkillScan version."""
    from skillscan import __version__

    typer.echo(__version__)


if __name__ == "__main__":
    app()

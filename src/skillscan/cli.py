from __future__ import annotations

from enum import StrEnum
from pathlib import Path

import typer
from rich.console import Console

from skillscan.report import Verdict, render_json, render_text
from skillscan.scan import scan_skill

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
        report = scan_skill(path)
    except FileNotFoundError as e:
        typer.secho(f"error: {e}", err=True, fg=typer.colors.RED)
        raise typer.Exit(code=2) from e
    except ValueError as e:
        typer.secho(f"error: {e}", err=True, fg=typer.colors.RED)
        raise typer.Exit(code=2) from e

    if fmt is OutputFormat.JSON:
        typer.echo(render_json(report))
    else:
        render_text(report, console=Console())

    raise typer.Exit(code=_EXIT_FOR_VERDICT[report.verdict])


@app.command()
def serve(
    port: int = typer.Option(8765, "--port", "-p", help="Port to listen on."),
    no_browser: bool = typer.Option(
        False,
        "--no-browser",
        help="Don't open the browser automatically.",
    ),
) -> None:
    """Start a local web UI for SkillScan (binds 127.0.0.1 only)."""
    try:
        import uvicorn
    except ImportError as e:
        typer.secho(
            "error: web UI dependencies missing. Install with: pip install 'skillscan[web]'",
            err=True,
            fg=typer.colors.RED,
        )
        raise typer.Exit(code=2) from e

    from skillscan.web.app import create_app

    host = "127.0.0.1"
    url = f"http://{host}:{port}/"
    typer.secho(
        f"SkillScan UI: {url}  (local only — press Ctrl-C to stop)",
        fg=typer.colors.GREEN,
    )

    if not no_browser:
        import threading
        import webbrowser

        threading.Timer(0.6, lambda: webbrowser.open(url)).start()

    uvicorn.run(create_app(), host=host, port=port, log_level="warning")


@app.command()
def version() -> None:
    """Print the SkillScan version."""
    from skillscan import __version__

    typer.echo(__version__)


if __name__ == "__main__":
    app()

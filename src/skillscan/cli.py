from pathlib import Path

import typer

app = typer.Typer(
    name="skillscan",
    help="Security analyzer for AI assistant skills.",
    no_args_is_help=True,
    add_completion=False,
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
        help="Path to the skill directory or SKILL.md file to analyze.",
    ),
) -> None:
    """Analyze a skill for security risks."""
    typer.echo(f"[{path}] análisis no implementado")


@app.command()
def version() -> None:
    """Print the SkillScan version."""
    from skillscan import __version__

    typer.echo(__version__)


if __name__ == "__main__":
    app()

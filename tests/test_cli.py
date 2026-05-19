from typer.testing import CliRunner

from skillscan.cli import app

runner = CliRunner()


def test_scan_prints_placeholder(tmp_path):
    result = runner.invoke(app, ["scan", str(tmp_path)])
    assert result.exit_code == 0
    assert "análisis no implementado" in result.stdout


def test_scan_rejects_missing_path():
    result = runner.invoke(app, ["scan", "/nonexistent/path/skillscan-test"])
    assert result.exit_code != 0


def test_version_command():
    result = runner.invoke(app, ["version"])
    assert result.exit_code == 0
    assert result.stdout.strip()

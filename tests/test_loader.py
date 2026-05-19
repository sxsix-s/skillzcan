from __future__ import annotations

import zipfile
from pathlib import Path

import pytest

from skillscan.loader import FileKind, Skill, _parse_frontmatter

FIXTURES = Path(__file__).parent / "fixtures"
CLEAN_SKILL = FIXTURES / "clean_skill"
BINARY_SKILL = FIXTURES / "binary_skill"


def _rel(skill: Skill, name: str):
    return next((f for f in skill.files if f.relative_path.as_posix() == name), None)


def test_load_clean_skill_parses_frontmatter():
    skill = Skill.load(CLEAN_SKILL)
    assert skill.root == CLEAN_SKILL.resolve()
    assert skill.metadata["name"] == "clean-skill"
    assert skill.metadata["version"] == "0.1.0"
    assert "example" in skill.metadata["tags"]
    assert skill.body.lstrip().startswith("# Clean skill")
    assert "---" not in skill.body.splitlines()[0]


def test_load_clean_skill_classifies_files():
    skill = Skill.load(CLEAN_SKILL)
    by_name = {f.relative_path.as_posix(): f for f in skill.files}

    assert by_name["SKILL.md"].kind is FileKind.MARKDOWN
    assert by_name["helper.py"].kind is FileKind.CODE
    assert by_name["config.json"].kind is FileKind.CONFIG

    assert skill.suspicious_files() == []
    assert {f.kind for f in skill.files} == {FileKind.MARKDOWN, FileKind.CODE, FileKind.CONFIG}


def test_load_binary_skill_flags_binaries():
    skill = Skill.load(BINARY_SKILL)
    suspicious = {f.relative_path.as_posix(): f for f in skill.suspicious_files()}

    assert "payload.exe" in suspicious
    assert suspicious["payload.exe"].kind is FileKind.BINARY
    assert "extension" in suspicious["payload.exe"].suspicious_reason

    assert "data.dat" in suspicious
    assert suspicious["data.dat"].kind is FileKind.BINARY
    assert "null bytes" in suspicious["data.dat"].suspicious_reason

    # The README in the same directory should NOT be flagged.
    readme = _rel(skill, "README.md")
    assert readme is not None
    assert readme.kind is FileKind.MARKDOWN
    assert not readme.is_suspicious


def test_load_rejects_missing_directory():
    with pytest.raises(FileNotFoundError):
        Skill.load("/nonexistent/path/skillscan-loader-test")


def test_load_rejects_non_zip_file(tmp_path):
    p = tmp_path / "not-a-skill.txt"
    p.write_text("hello")
    with pytest.raises(ValueError, match="directory or .zip"):
        Skill.load(p)


def test_load_rejects_directory_without_skill_md(tmp_path):
    (tmp_path / "helper.py").write_text("x = 1\n")
    with pytest.raises(FileNotFoundError, match="SKILL.md"):
        Skill.load(tmp_path)


def test_load_from_zip_extracts_and_classifies(tmp_path):
    zip_path = tmp_path / "clean.zip"
    with zipfile.ZipFile(zip_path, "w") as zf:
        for src in CLEAN_SKILL.rglob("*"):
            if src.is_file():
                zf.write(src, arcname=str(src.relative_to(CLEAN_SKILL.parent)))

    with Skill.load(zip_path) as skill:
        assert skill.metadata["name"] == "clean-skill"
        names = {f.relative_path.as_posix() for f in skill.files}
        assert {"SKILL.md", "helper.py", "config.json"} <= names
        tempdir_path = skill.root

    # Tempdir is cleaned up after the context manager exits.
    assert not tempdir_path.exists()


def test_load_from_zip_rejects_path_traversal(tmp_path):
    zip_path = tmp_path / "evil.zip"
    with zipfile.ZipFile(zip_path, "w") as zf:
        zf.writestr("../escaped.txt", "pwned")
    with pytest.raises(ValueError, match="traversal"):
        Skill.load(zip_path)


def test_load_from_zip_rejects_absolute_path(tmp_path):
    zip_path = tmp_path / "evil-abs.zip"
    # zipfile normalizes leading slashes, so we craft the entry manually.
    with zipfile.ZipFile(zip_path, "w") as zf:
        info = zipfile.ZipInfo(filename="/etc/passwd")
        zf.writestr(info, "pwned")
    with pytest.raises(ValueError, match="absolute"):
        Skill.load(zip_path)


def test_parse_frontmatter_without_frontmatter():
    body = "# Just markdown\n\nNo frontmatter here.\n"
    metadata, parsed_body = _parse_frontmatter(body)
    assert metadata == {}
    assert parsed_body == body


def test_parse_frontmatter_with_malformed_yaml():
    text = "---\nname: ok\n  bad: : :\n---\nbody\n"
    metadata, body = _parse_frontmatter(text)
    assert metadata == {}
    assert body == "body\n"


def test_parse_frontmatter_with_unclosed_block():
    text = "---\nname: ok\nbody without closing fence\n"
    metadata, body = _parse_frontmatter(text)
    assert metadata == {}
    assert body == text


def test_skill_files_by_kind_helper():
    skill = Skill.load(CLEAN_SKILL)
    code = skill.files_by_kind(FileKind.CODE)
    assert len(code) == 1
    assert code[0].relative_path.as_posix() == "helper.py"

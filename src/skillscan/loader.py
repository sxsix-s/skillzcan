from __future__ import annotations

import tempfile
import zipfile
from dataclasses import dataclass, field
from enum import StrEnum
from pathlib import Path

import yaml


class FileKind(StrEnum):
    MARKDOWN = "markdown"
    CODE = "code"
    CONFIG = "config"
    BINARY = "binary"
    UNKNOWN = "unknown"


MARKDOWN_EXTS: frozenset[str] = frozenset({".md", ".markdown", ".mdx"})

CODE_EXTS: frozenset[str] = frozenset({
    ".py", ".pyw",
    ".js", ".mjs", ".cjs", ".jsx",
    ".ts", ".tsx",
    ".sh", ".bash", ".zsh", ".fish",
    ".rb", ".go", ".rs",
    ".c", ".cc", ".cpp", ".cxx", ".h", ".hh", ".hpp",
    ".java", ".kt", ".kts", ".scala", ".clj",
    ".swift", ".m", ".mm",
    ".php", ".lua", ".pl", ".pm",
    ".ps1", ".psm1",
    ".r", ".jl",
})

CONFIG_EXTS: frozenset[str] = frozenset({
    ".json", ".yaml", ".yml", ".toml",
    ".ini", ".cfg", ".conf", ".properties",
    ".env",
})

SUSPICIOUS_BINARY_EXTS: frozenset[str] = frozenset({
    ".exe", ".dll", ".so", ".dylib",
    ".bin", ".o", ".a", ".lib", ".obj",
    ".class", ".jar", ".pyc", ".pyo", ".pyd",
    ".msi", ".com", ".app", ".deb", ".rpm", ".pkg", ".dmg",
})

SKIPPED_DIRS: frozenset[str] = frozenset({".git"})

BINARY_SNIFF_BYTES = 8192


@dataclass(frozen=True)
class SkillFile:
    path: Path
    relative_path: Path
    kind: FileKind
    size: int
    is_suspicious: bool = False
    suspicious_reason: str | None = None


@dataclass
class Skill:
    """A skill loaded from a directory or .zip archive.

    Use `Skill.load(path)` to construct. If the source is a .zip, the contents
    are extracted to a temporary directory that lives until `close()` is called
    (or the `Skill` is used as a context manager).
    """

    root: Path
    source: Path
    metadata: dict
    body: str
    raw_skill_md: str
    files: list[SkillFile]
    _tempdir: tempfile.TemporaryDirectory | None = field(default=None, repr=False)

    @classmethod
    def load(cls, path: str | Path) -> Skill:
        source = Path(path).resolve()
        if not source.exists():
            raise FileNotFoundError(source)

        tempdir: tempfile.TemporaryDirectory | None = None
        if source.is_file():
            if source.suffix.lower() != ".zip":
                raise ValueError(
                    f"expected a directory or .zip archive, got file: {source}"
                )
            tempdir = tempfile.TemporaryDirectory(prefix="skillscan-")
            try:
                _safe_extract_zip(source, Path(tempdir.name))
                root = _find_skill_root(Path(tempdir.name))
            except Exception:
                tempdir.cleanup()
                raise
        elif source.is_dir():
            root = source
        else:
            raise ValueError(f"unsupported path: {source}")

        skill_md = _find_skill_md(root)
        if skill_md is None:
            if tempdir is not None:
                tempdir.cleanup()
            raise FileNotFoundError(f"no SKILL.md found in {root}")

        raw = skill_md.read_text(encoding="utf-8", errors="replace")
        metadata, body = _parse_frontmatter(raw)
        files = list(_enumerate_files(root))

        return cls(
            root=root,
            source=source,
            metadata=metadata,
            body=body,
            raw_skill_md=raw,
            files=files,
            _tempdir=tempdir,
        )

    def close(self) -> None:
        if self._tempdir is not None:
            self._tempdir.cleanup()
            self._tempdir = None

    def __enter__(self) -> Skill:
        return self

    def __exit__(self, *exc: object) -> None:
        self.close()

    def suspicious_files(self) -> list[SkillFile]:
        return [f for f in self.files if f.is_suspicious]

    def files_by_kind(self, kind: FileKind) -> list[SkillFile]:
        return [f for f in self.files if f.kind is kind]


def _parse_frontmatter(text: str) -> tuple[dict, str]:
    """Split a SKILL.md document into (frontmatter dict, body string).

    Frontmatter is the YAML between two `---` lines at the top of the file. If
    absent or malformed, returns ({}, original_text).
    """
    normalized = text.lstrip("﻿")
    if not (normalized.startswith("---\n") or normalized.startswith("---\r\n")):
        return {}, text

    lines = normalized.splitlines(keepends=True)
    end_idx: int | None = None
    for i in range(1, len(lines)):
        if lines[i].rstrip("\r\n") == "---":
            end_idx = i
            break
    if end_idx is None:
        return {}, text

    fm_text = "".join(lines[1:end_idx])
    body = "".join(lines[end_idx + 1:])
    if body.startswith("\n"):
        body = body[1:]

    try:
        metadata = yaml.safe_load(fm_text)
    except yaml.YAMLError:
        return {}, body
    if not isinstance(metadata, dict):
        return {}, body
    return metadata, body


def _find_skill_md(root: Path) -> Path | None:
    direct = root / "SKILL.md"
    if direct.is_file():
        return direct
    for entry in root.iterdir():
        if entry.is_file() and entry.name.lower() == "skill.md":
            return entry
    return None


def _enumerate_files(root: Path):
    for p in sorted(root.rglob("*")):
        rel = p.relative_to(root)
        if any(part in SKIPPED_DIRS for part in rel.parts):
            continue
        if not p.is_file() or p.is_symlink():
            continue
        kind, suspicious, reason = _classify(p)
        try:
            size = p.stat().st_size
        except OSError:
            size = 0
        yield SkillFile(
            path=p,
            relative_path=rel,
            kind=kind,
            size=size,
            is_suspicious=suspicious,
            suspicious_reason=reason,
        )


def _classify(path: Path) -> tuple[FileKind, bool, str | None]:
    ext = path.suffix.lower()

    if ext in SUSPICIOUS_BINARY_EXTS:
        return FileKind.BINARY, True, f"suspicious binary extension: {ext}"

    try:
        with path.open("rb") as f:
            chunk = f.read(BINARY_SNIFF_BYTES)
    except OSError:
        return FileKind.UNKNOWN, False, None

    if b"\x00" in chunk:
        return FileKind.BINARY, True, "null bytes in file content"

    if ext in MARKDOWN_EXTS:
        return FileKind.MARKDOWN, False, None
    if ext in CODE_EXTS:
        return FileKind.CODE, False, None
    if ext in CONFIG_EXTS:
        return FileKind.CONFIG, False, None
    return FileKind.UNKNOWN, False, None


def _safe_extract_zip(zip_path: Path, dest: Path) -> None:
    """Extract a zip archive, rejecting absolute paths and `..` traversal."""
    with zipfile.ZipFile(zip_path) as zf:
        for member in zf.infolist():
            name = member.filename
            if name.startswith(("/", "\\")):
                raise ValueError(f"unsafe absolute path in zip: {name!r}")
            parts = Path(name.replace("\\", "/")).parts
            if any(part == ".." for part in parts):
                raise ValueError(f"unsafe traversal in zip entry: {name!r}")
        zf.extractall(dest)


def _find_skill_root(extract_root: Path) -> Path:
    """If a zip extracts into a single top-level directory, use that as root."""
    entries = [e for e in extract_root.iterdir() if not e.name.startswith("__MACOSX")]
    if len(entries) == 1 and entries[0].is_dir():
        return entries[0]
    return extract_root

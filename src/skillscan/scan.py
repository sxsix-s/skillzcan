"""Unified scan entry point used by every front-end (CLI, web UI, future SDK).

Layers are wired in here. Adding a new layer = add one line; every front-end
picks it up without changes.
"""

from __future__ import annotations

from pathlib import Path

from skillscan.analyzers.patterns import RuleEngine
from skillscan.core.finding import Finding
from skillscan.loader import Skill
from skillscan.report import Report


def scan_skill(path: str | Path) -> Report:
    """Load a skill from `path` and return a unified :class:`Report`.

    `path` may be a directory containing a SKILL.md, or a .zip archive.
    Raises FileNotFoundError or ValueError for invalid inputs (same as
    :meth:`Skill.load`).
    """
    skill = Skill.load(path)
    try:
        findings: list[Finding] = []
        findings.extend(RuleEngine().scan_skill(skill))
        # Future layers append to `findings` here; nothing else needs to change.
        return Report.build(skill, findings)
    finally:
        skill.close()

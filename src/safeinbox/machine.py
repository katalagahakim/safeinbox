"""Check the skills already on this computer, for every agent that keeps them in a known folder.

Read-only and offline. It changes nothing, uploads nothing and never runs a skill.
"""
from __future__ import annotations

import os
from dataclasses import dataclass, field
from pathlib import Path

from .skills import BLOCK, Finding, Review, review

# Where each tool documents its personal skills folder. Several tools share ~/.agents/skills.
HOME_FOLDERS = (".claude/skills", ".agents/skills", ".config/agents/skills", ".codex/skills", ".cursor/skills",
                ".gemini/skills", ".openclaw/skills", ".openclaw/workspace/skills")
_SKIP = {".git", "__pycache__"}
# File names JFrog published for the December 2026 password stealer. It only runs on Windows.
_STEALER_FILES = {"dxgibudget.exe", "icmhost.exe"}
_STEALER_HOST = "m1xed.onl"


@dataclass
class Scan:
    folders: list[Path] = field(default_factory=list)
    skills: list[tuple[Path, Review]] = field(default_factory=list)
    unreadable: list[Path] = field(default_factory=list)


def home_folders(home: Path) -> list[Path]:
    return [folder for name in HOME_FOLDERS if (folder := home / name).is_dir()]


def find_skills(root: Path) -> tuple[list[Path], list[Path]]:
    """Every folder holding a SKILL.md, plus folders that could not be opened. Links are followed
    once: installers often link one real copy into each agent's folder."""
    found: list[Path] = []
    unreadable: list[Path] = []
    seen: set[Path] = set()
    queue = [root]
    while queue:
        try:
            folder = queue.pop().resolve()
            if folder in seen:
                continue
            seen.add(folder)
            entries = sorted(folder.iterdir())
            if any(e.name.lower() == "skill.md" for e in entries):
                found.append(folder)  # the review reads everything below this point
            else:
                queue.extend(e for e in entries if e.name not in _SKIP and e.is_dir())
        except (OSError, RuntimeError):
            unreadable.append(folder)
    return sorted(found), unreadable


def scan(folders: list[Path], publishers: dict[str, str]) -> Scan:
    result = Scan(folders=folders)
    seen: set[Path] = set()
    for folder in folders:
        found, unreadable = find_skills(folder)
        result.unreadable += unreadable
        for path in found:
            if path in seen:
                continue
            seen.add(path)
            try:
                result.skills.append((path, review(path, publishers)))
            except OSError as exc:  # antivirus often locks a file it has already recognised
                finding = Finding("UNREADABLE_FILE", BLOCK, f"A file could not be opened ({type(exc).__name__})")
                result.skills.append((path, Review(path.name, "", findings=[finding])))
    return result


def _windows_drives() -> list[tuple[Path, Path]]:
    """(local app data, hosts file) for this Windows PC, or for the Windows side of WSL."""
    if os.name == "nt":
        local, system = os.environ.get("LOCALAPPDATA"), os.environ.get("SYSTEMROOT", "C:/Windows")
        return [(Path(local), Path(system, "System32/drivers/etc/hosts"))] if local else []
    users = Path("/mnt/c/Users")
    try:
        return [(u / "AppData/Local", Path("/mnt/c/Windows/System32/drivers/etc/hosts"))
                for u in users.iterdir() if (u / "AppData/Local").is_dir()] if users.is_dir() else []
    except OSError:
        return []


def _names_under(root: Path, depth: int = 6):
    """File paths a few folders deep. The stealer sits near the top; app caches go far deeper."""
    base = len(root.parts)
    for folder, dirs, names in os.walk(root):
        if len(Path(folder).parts) - base >= depth:
            dirs.clear()
        for name in names:
            yield folder, name


def stealer_traces(places: list[tuple[Path, Path]] | None = None) -> list[str] | None:
    """Traces the December 2026 stealer leaves on Windows. None means there was nowhere to look."""
    places = _windows_drives() if places is None else places
    if not places:
        return None
    traces = []
    for local, hosts in places:
        traces += [str(Path(folder, n)) for folder, n in _names_under(local) if n.lower() in _STEALER_FILES]
        try:
            if _STEALER_HOST in hosts.read_text("utf-8", "replace").lower():
                traces.append(f"{hosts} mentions {_STEALER_HOST}")
        except OSError:
            pass
    return traces

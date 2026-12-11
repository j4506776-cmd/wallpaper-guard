"""定位 Steam 库和 Wallpaper Engine（AppID 431960）的创意工坊内容目录。"""

from __future__ import annotations

import re
import string
from pathlib import Path

WE_APPID = "431960"


def _registry_steam_paths() -> list[Path]:
    paths: list[Path] = []
    try:
        import winreg
    except ImportError:
        return paths
    keys = (
        (winreg.HKEY_CURRENT_USER, r"Software\Valve\Steam", "SteamPath"),
        (winreg.HKEY_LOCAL_MACHINE, r"SOFTWARE\WOW6432Node\Valve\Steam", "InstallPath"),
        (winreg.HKEY_LOCAL_MACHINE, r"SOFTWARE\Valve\Steam", "InstallPath"),
    )
    for root, key_path, value_name in keys:
        try:
            with winreg.OpenKey(root, key_path) as key:
                value, _ = winreg.QueryValueEx(key, value_name)
                if value:
                    paths.append(Path(str(value)))
        except OSError:
            continue
    return paths


def _library_folders(steam_root: Path) -> list[Path]:
    vdf = steam_root / "steamapps" / "libraryfolders.vdf"
    if not vdf.is_file():
        return []
    try:
        text = vdf.read_text(encoding="utf-8", errors="replace")
    except OSError:
        return []
    folders: list[Path] = []
    for match in re.finditer(r'"path"\s+"([^"]+)"', text):
        folders.append(Path(match.group(1).replace("\\\\", "\\")))
    # 旧版格式："1" "D:\\SteamLibrary"
    for match in re.finditer(r'^\s*"\d+"\s+"([^"]+)"', text, re.MULTILINE):
        value = match.group(1).replace("\\\\", "\\")
        if value not in {"", "0"}:
            folders.append(Path(value))
    return folders


def steam_roots(deep: bool = False) -> list[Path]:
    candidates = _registry_steam_paths()
    for root in list(candidates):
        candidates.extend(_library_folders(root))
    if deep:
        for drive in string.ascii_uppercase:
            base = Path(f"{drive}:\\")
            if not base.exists():
                continue
            for name in ("SteamLibrary", "Steam", r"Program Files (x86)\Steam", r"Program Files\Steam", r"Games\Steam"):
                candidate = base / name
                if candidate.is_dir():
                    candidates.append(candidate)
    unique: list[Path] = []
    seen: set[str] = set()
    for path in candidates:
        try:
            resolved = path.expanduser().resolve()
        except OSError:
            continue
        key = str(resolved).lower()
        if key in seen or not resolved.is_dir():
            continue
        seen.add(key)
        unique.append(resolved)
    return unique


def workshop_dirs(deep: bool = False) -> list[Path]:
    found: list[Path] = []
    seen: set[str] = set()
    for root in steam_roots(deep):
        content = root / "steamapps" / "workshop" / "content" / WE_APPID
        if content.is_dir():
            key = str(content).lower()
            if key not in seen:
                seen.add(key)
                found.append(content)
    return found


def item_dirs(content_dir: Path) -> list[Path]:
    try:
        entries = [entry for entry in content_dir.iterdir() if entry.is_dir()]
    except OSError:
        return []
    return sorted(entries, key=lambda p: p.name)


def _safe_iterdir(path: Path) -> list[Path]:
    try:
        return list(path.iterdir())
    except OSError:
        return []


def resolve_item_root(path: Path) -> Path | None:
    """把任意用户输入归一化成“包含一堆数字条目”的目录。"""
    path = path.resolve()
    if not path.is_dir():
        return None
    if (path / "project.json").is_file():
        return path.parent
    candidates = [
        path,
        path / WE_APPID,
        path / "content" / WE_APPID,
        path / "workshop" / "content" / WE_APPID,
        path / "steamapps" / "workshop" / "content" / WE_APPID,
    ]
    for candidate in candidates:
        if candidate.is_dir() and any(entry.is_dir() for entry in _safe_iterdir(candidate)):
            if candidate.name == WE_APPID or any((entry / "project.json").is_file() for entry in _safe_iterdir(candidate)):
                return candidate
    return None

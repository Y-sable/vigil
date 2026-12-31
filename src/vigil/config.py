"""Settings from ``.vigil.toml`` or ``[tool.vigil]`` in ``pyproject.toml``."""

from __future__ import annotations

import fnmatch
from dataclasses import dataclass
from pathlib import Path

try:  # Python 3.11+
    import tomllib
except ModuleNotFoundError:  # pragma: no cover - 3.10 runs with the defaults
    tomllib = None


@dataclass(frozen=True)
class Config:
    """What the repository asks vigil to change: complexity, skipped paths and rules."""

    max_complexity: int | None = None
    exclude: tuple[str, ...] = ()
    disabled_rules: tuple[str, ...] = ()

    def skips(self, rel_path: str, rule: str) -> bool:
        """Whether this finding is excluded by path or by rule."""
        if rule in self.disabled_rules:
            return True
        return any(
            fnmatch.fnmatch(rel_path, pattern)
            or rel_path == pattern.rstrip("/")
            or rel_path.startswith(pattern.rstrip("/") + "/")
            for pattern in self.exclude
        )


def _settings(root: Path) -> dict:
    if tomllib is None:
        return {}
    local = root / ".vigil.toml"
    if local.is_file():
        return tomllib.loads(local.read_text(encoding="utf-8"))
    pyproject = root / "pyproject.toml"
    if not pyproject.is_file():
        return {}
    data = tomllib.loads(pyproject.read_text(encoding="utf-8"))
    tool = data.get("tool", {})
    return tool.get("vigil", {}) if isinstance(tool, dict) else {}


def load_config(root: Path) -> Config:
    """Read the repository's settings; a missing or malformed file means the defaults."""
    try:
        table = _settings(root)
    except (OSError, ValueError):
        return Config()
    if not isinstance(table, dict):
        return Config()
    complexity = table.get("max_complexity")
    if not isinstance(complexity, int) or isinstance(complexity, bool):
        complexity = None
    return Config(
        max_complexity=complexity,
        exclude=tuple(p for p in table.get("exclude") or () if isinstance(p, str)),
        disabled_rules=tuple(r for r in table.get("disabled_rules") or () if isinstance(r, str)),
    )

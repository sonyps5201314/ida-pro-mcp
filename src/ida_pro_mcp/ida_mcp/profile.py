"""Profile files whitelist MCP tools by name.

Format: one tool name per line; ``#`` starts a comment; blank lines are ignored.
Passed to ``idalib-mcp --profile PATH`` or exported from ``/config.html``.
"""

import logging
import os
from pathlib import Path
from typing import Iterable

logger = logging.getLogger(__name__)


def env_profile_path(env_var: str = "IDA_MCP_PROFILE") -> Path | None:
    raw = os.environ.get(env_var, "").strip()
    return Path(raw) if raw else None


def resolve_profile_path(profile: Path) -> Path:
    if profile.is_absolute() or profile.exists():
        return profile.resolve()
    repo_candidate = Path(__file__).resolve().parents[3] / profile
    if repo_candidate.exists():
        return repo_candidate.resolve()
    return profile


def load_default_profile(
    env_var: str = "IDA_MCP_PROFILE",
) -> tuple[set[str] | None, Path | None]:
    raw_path = env_profile_path(env_var)
    if raw_path is None:
        return None, None
    resolved = resolve_profile_path(raw_path)
    try:
        return load_profile(resolved), resolved
    except (OSError, UnicodeDecodeError) as e:
        logger.warning("Failed to load default profile %s: %s", resolved, e)
        return None, None


def parse_profile(text: str) -> set[str]:
    """Parse profile text into a set of tool names."""
    names: set[str] = set()
    for line in text.splitlines():
        name = line.split("#", 1)[0].strip()
        if name:
            names.add(name)
    return names


def load_profile(path: str | Path) -> set[str]:
    """Read a profile file and return its whitelisted tool names."""
    return parse_profile(Path(path).read_text(encoding="utf-8"))


def dump_profile(names: Iterable[str], *, header: str | None = None) -> str:
    """Serialize tool names into profile file format (deterministic order)."""
    lines = []
    if header:
        lines.extend(f"# {line}" for line in header.splitlines())
        lines.append("")
    lines.extend(sorted(names))
    return "\n".join(lines) + "\n"


def apply_profile(
    tools: dict,
    whitelist: set[str],
    *,
    protected: Iterable[str] = (),
) -> tuple[list[str], list[str]]:
    """Filter ``tools`` in place to ``whitelist`` plus ``protected`` names.

    Returns ``(kept, unknown)``: tools from the whitelist that survived, and
    whitelist entries that did not match any registered tool.
    """
    keep = whitelist | set(protected)
    unknown = sorted(whitelist - set(tools))
    for name in list(tools):
        if name not in keep:
            tools.pop(name)
    kept = sorted(set(tools) & whitelist)
    return kept, unknown

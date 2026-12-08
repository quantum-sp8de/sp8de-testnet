# SPDX-License-Identifier: Apache-2.0
"""ANSI Table Renderer & Universal `--json` Output Formatter (`sp8de_cli/output.py`)."""

from __future__ import annotations

import json
import os
import re
import sys
from typing import Any, Callable, Dict, Iterable, List, Mapping, Optional, Sequence, TextIO

from sp8de_cli.firewall import EXIT_SECRET_REJECTED, emit_firewall_rejection, inspect_outbound_text, scrub_outbound_text

_ANSI_ESCAPE_RE = re.compile(r"\x1b\[[0-9;]*m")


def use_ansi_color(stream: Optional[TextIO] = None) -> bool:
    """Return True when ANSI styling is supported (`FORCE_COLOR=1` overrides `NO_COLOR`)."""
    if os.environ.get("FORCE_COLOR", "").lower() in ("1", "true", "yes"):
        return True
    if os.environ.get("NO_COLOR") is not None:
        return False
    if os.environ.get("TERM", "").lower() == "dumb":
        return False
    target = sys.stdout if stream is None else stream
    return bool(hasattr(target, "isatty") and target.isatty())


class AnsiStyle:
    """Minimal zero-dependency Matte-Carbon / Cyan ANSI palette."""

    def __init__(self, enabled: Optional[bool] = None) -> None:
        self.enabled = use_ansi_color() if enabled is None else bool(enabled)

    def _wrap(self, code: str, text: str) -> str:
        if not self.enabled:
            return text
        return f"\x1b[{code}m{text}\x1b[0m"

    def bold(self, text: str) -> str:
        return self._wrap("1", text)

    def dim(self, text: str) -> str:
        return self._wrap("2", text)

    def cyan(self, text: str) -> str:
        return self._wrap("36", text)

    def green(self, text: str) -> str:
        return self._wrap("32", text)

    def yellow(self, text: str) -> str:
        return self._wrap("33", text)

    def red(self, text: str) -> str:
        return self._wrap("31", text)

    def badge(self, ok: Optional[bool], label: Optional[str] = None) -> str:
        if ok is True:
            return self.green(label or "PASS")
        if ok is False:
            return self.red(label or "FAIL")
        return self.yellow(label or "INFO")


def visible_len(text: str) -> int:
    return len(_ANSI_ESCAPE_RE.sub("", text))


def _pad_cell(text: str, width: int) -> str:
    pad = max(0, width - visible_len(text))
    return text + (" " * pad)


def render_table(
    headers: Sequence[str],
    rows: Iterable[Sequence[Any]],
    *,
    title: Optional[str] = None,
    style: Optional[AnsiStyle] = None,
) -> str:
    """Render a clean box-drawn ASCII/UTF-8 table with ANSI-aware column widths."""
    st = style or AnsiStyle()
    str_headers = [str(h) for h in headers]
    str_rows: List[List[str]] = [[str(cell) for cell in row] for row in rows]

    widths = [visible_len(h) for h in str_headers]
    for row in str_rows:
        for idx, cell in enumerate(row):
            if idx < len(widths):
                widths[idx] = max(widths[idx], visible_len(cell))
            else:
                widths.append(visible_len(cell))

    lines: List[str] = []
    if title:
        lines.append(st.bold(st.cyan(f"=== {title} ===")))

    sep = "+-" + "-+-".join("-" * w for w in widths) + "-+"
    hdr_cells = [st.bold(_pad_cell(h, widths[i])) for i, h in enumerate(str_headers)]
    lines.append(sep)
    lines.append("| " + " | ".join(hdr_cells) + " |")
    lines.append(sep)
    for row in str_rows:
        padded = [
            _pad_cell(row[i] if i < len(row) else "", widths[i])
            for i in range(len(widths))
        ]
        lines.append("| " + " | ".join(padded) + " |")
    lines.append(sep)
    return "\n".join(lines)


def render_kv_panel(
    title: str,
    items: Sequence[tuple[str, Any]],
    *,
    style: Optional[AnsiStyle] = None,
) -> str:
    """Render a clean two-column key/value summary panel."""
    return render_table(("Field", "Value"), [(k, v) for k, v in items], title=title, style=style)


def emit_result(
    payload: Mapping[str, Any],
    *,
    json_mode: bool,
    human_renderer: Optional[Callable[[Mapping[str, Any], AnsiStyle], str]] = None,
    exit_code: int = 0,
) -> int:
    """Emit JSON or human-readable output after outbound `SecretFirewall` scrubbing."""
    json_text = json.dumps(dict(payload), indent=2, sort_keys=True)
    hit = inspect_outbound_text(json_text)
    if hit is not None:
        return emit_firewall_rejection(hit, json_mode=json_mode)

    if json_mode:
        sys.stdout.write(json_text + "\n")
        sys.stdout.flush()
        return exit_code

    st = AnsiStyle()
    if human_renderer is not None:
        rendered = human_renderer(payload, st)
    else:
        rendered = render_kv_panel(
            "SP8DE CLI Result",
            [(str(k), json.dumps(v) if isinstance(v, (dict, list)) else str(v)) for k, v in payload.items()],
            style=st,
        )
    safe_rendered = scrub_outbound_text(rendered)
    sys.stdout.write(safe_rendered.rstrip("\n") + "\n")
    sys.stdout.flush()
    return exit_code

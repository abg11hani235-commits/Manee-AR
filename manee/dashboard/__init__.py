"""Arabic RTL Audit Dashboard loader."""

from __future__ import annotations

from functools import lru_cache
from pathlib import Path

DASHBOARD_HTML_PATH = Path(__file__).parent / "index.html"


@lru_cache(maxsize=1)
def load_dashboard_html() -> str:
    """Return the self-contained Arabic RTL Audit Dashboard HTML."""
    return DASHBOARD_HTML_PATH.read_text(encoding="utf-8")


__all__ = ["DASHBOARD_HTML_PATH", "load_dashboard_html"]

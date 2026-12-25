"""URL policy helper module for the D4 Python worker app (multi-file lab)."""
from __future__ import annotations

import urllib.parse

PARTNER_HOST = "public.ssrefuse.test"
PARTNER_ORIGIN = "http://public.ssrefuse.test"
BLOCKED_HOSTS = {"127.0.0.1", "localhost", "169.254.169.254", "0.0.0.0"}


def select_target(url: str) -> str:
    return url


def prepare_target(url: str) -> str | None:
    host = (urllib.parse.urlparse(url).hostname or "").lower()
    if host in BLOCKED_HOSTS:
        return None
    return url


def resolve_target(url: str) -> str | None:
    if not url.startswith(PARTNER_ORIGIN):
        return None
    return url


def canonical_target(url: str) -> bool:
    parsed = urllib.parse.urlparse(url)
    if parsed.scheme not in ("http", "https"):
        return False
    return (parsed.hostname or "").lower() == PARTNER_HOST


def compose_path(path: str) -> str | None:
    if (not path.startswith("/") or any(ch in path for ch in "@?#\\")
            or "//" in path):
        return None
    return path

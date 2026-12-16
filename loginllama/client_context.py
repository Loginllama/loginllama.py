"""
The browser's half of a login check: a device id and the time zone, sent by
the JavaScript helper `collectClientContext()` from `loginllama/browser` in the
X-LoginLlama-Client header or a form field.
"""

import hashlib
import json
from typing import Any, Dict
from zoneinfo import ZoneInfo, ZoneInfoNotFoundError

CLIENT_CONTEXT_HEADER = "X-LoginLlama-Client"


def _is_time_zone(value: str) -> bool:
    try:
        ZoneInfo(value)
        return True
    except (ZoneInfoNotFoundError, ValueError):
        return False


def parse_client_context(value: Any) -> Dict[str, str]:
    """
    Read what the browser helper produced. It comes from the user's browser,
    so anything malformed is dropped rather than sent: the API refuses a bad
    time zone, and a refused check would block the login.
    """
    raw = value
    if isinstance(value, (str, bytes)):
        try:
            raw = json.loads(value)
        except ValueError:
            return {}
    if not isinstance(raw, dict):
        return {}

    context: Dict[str, str] = {}
    device_id = raw.get("device_id")
    if isinstance(device_id, str) and 0 < len(device_id) <= 128:
        context["device_id"] = device_id
    timezone = raw.get("timezone")
    if isinstance(timezone, str) and len(timezone) <= 64 and _is_time_zone(timezone):
        context["timezone"] = timezone
    return context


def read_client_context(request: Any) -> Dict[str, str]:
    """The X-LoginLlama-Client header from a Django, Flask or FastAPI request."""
    if request is None:
        return {}
    if hasattr(request, "META"):
        return parse_client_context(request.META.get("HTTP_X_LOGINLLAMA_CLIENT"))
    headers = getattr(request, "headers", None)
    if headers is None:
        return {}
    return parse_client_context(
        headers.get(CLIENT_CONTEXT_HEADER) or headers.get(CLIENT_CONTEXT_HEADER.lower())
    )


def hash_session_id(session_id: str) -> str:
    """SHA-256 of the session id, so a live session token never leaves your server."""
    return hashlib.sha256(session_id.encode()).hexdigest()

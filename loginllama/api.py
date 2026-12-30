from typing import Any, Dict, Optional

import requests

# Long enough for a normal check, short enough not to hold up a login.
TIMEOUT_SECONDS = 2


def unavailable(message: str, on_unavailable: str = "open") -> Dict[str, Any]:
    return {
        "status": "unavailable",
        "message": message,
        "codes": [],
        # 0 lets the login through on the usual risk_score > 5 check; 10
        # (max) makes a "closed" integration block it the same way.
        "risk_score": 10 if on_unavailable == "closed" else 0,
        "recommended_action": "deny" if on_unavailable == "closed" else "allow",
        "environment": "unknown",
    }


def action_for_score(score: int) -> str:
    """The API's ladder, for an API too old to send recommended_action."""
    if score >= 8:
        return "deny"
    if score >= 6:
        return "step_up"
    return "allow"


def flatten(body: Any) -> Any:
    """
    The API answers in JSON:API; the SDK's result is flat, as in the Node and
    PHP SDKs. A body without `data.attributes` is passed through.
    """
    attributes = (body or {}).get("data", {}).get("attributes")
    if not isinstance(attributes, dict):
        return body
    meta = body.get("meta") or {}
    score = attributes.get("risk_score", 0)
    return {
        "status": "success" if attributes.get("status") == "pass" else "error",
        "message": attributes.get("message"),
        "codes": attributes.get("risk_codes", []),
        "risk_score": score,
        "recommended_action": attributes.get("recommended_action")
        or action_for_score(score),
        "environment": meta.get("environment", "production"),
        "unrecognized_device": attributes.get("unrecognized_device"),
        "authentication_outcome": attributes.get("authentication_outcome"),
        "email_sent": meta.get("email_sent"),
        "meta": meta,
    }


class Api:
    # on_unavailable defaults to "open": most teams would rather let a
    # login through during a LoginLlama outage than lock everyone out over
    # it. Pass "closed" if a blocked login matters more to you than an
    # available one.
    def __init__(
        self,
        default_headers: Dict[str, str],
        url: str,
        on_unavailable: str = "open",
    ):
        self.headers: Dict[str, str] = {
            "X-LOGINLLAMA-SOURCE": "python-sdk",
            "X-LOGINLLAMA-VERSION": "1",
            "Content-Type": "application/json",
            **default_headers,
        }
        self.base_url = url
        self.on_unavailable = on_unavailable

    def _unavailable(self, message: str) -> Dict[str, Any]:
        return unavailable(message, self.on_unavailable)

    def get(self, url: str) -> Any:
        response = requests.get(
            f"{self.base_url}{url}", headers=self.headers, timeout=5
        )
        response.raise_for_status()
        return response.json()

    # What a connection failure or timeout resolves to is controlled by
    # on_unavailable (see __init__); it never raises for one, so an outage
    # can't throw an unhandled error into a login flow either way. A 4xx
    # still raises, because a bad key or an exhausted quota is a real
    # answer the caller has to fix.
    def post(self, url: str, params: Optional[Dict[str, Any]] = None) -> Any:
        try:
            response = requests.post(
                f"{self.base_url}{url}",
                json=params or {},
                headers=self.headers,
                timeout=TIMEOUT_SECONDS,
            )
        except (requests.ConnectionError, requests.Timeout) as error:
            return self._unavailable(str(error))

        if response.status_code >= 500:
            return self._unavailable(f"{response.status_code}: {response.text[:200]}")
        response.raise_for_status()
        try:
            return flatten(response.json())
        except ValueError as error:
            return self._unavailable(f"Response was not JSON: {error}")

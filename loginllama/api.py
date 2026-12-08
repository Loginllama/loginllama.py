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
        "environment": "unknown",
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
            return response.json()
        except ValueError as error:
            return self._unavailable(f"Response was not JSON: {error}")

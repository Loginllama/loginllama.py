import hashlib
import hmac
import os
from dataclasses import dataclass
from enum import Enum
from typing import Any, Dict, List, Optional, Union

from .api import Api
from .context_detector import ContextDetector
from .ip_extractor import IPExtractor

API_ENDPOINT = os.getenv("LOGINLLAMA_API_BASE_URL", "https://loginllama.app/api/v1")


class LoginCheckStatus(Enum):
    """Status codes returned by the LoginLlama API"""

    VALID = "login_valid"
    INVALID = "login_invalid"
    IP_ADDRESS_SUSPICIOUS = "ip_address_suspicious"
    DEVICE_FINGERPRINT_SUSPICIOUS = "device_fingerprint_suspicious"
    LOCATION_FINGERPRINT_SUSPICIOUS = "location_fingerprint_suspicious"
    BEHAVIORAL_FINGERPRINT_SUSPICIOUS = "behavioral_fingerprint_suspicious"
    KNOWN_TOR_EXIT_NODE = "known_tor_exit_node"
    KNOWN_PROXY = "known_proxy"
    KNOWN_VPN = "known_vpn"
    KNOWN_BOTNET = "known_botnet"
    KNOWN_BOT = "known_bot"
    IP_ADDRESS_NOT_USED_BEFORE = "ip_address_not_used_before"
    DEVICE_FINGERPRINT_NOT_USED_BEFORE = "device_fingerprint_not_used_before"
    AI_DETECTED_SUSPICIOUS = "ai_detected_suspicious"
    NEW_LOGIN_LOCATION = "new_login_location"
    IMPOSSIBLE_TRAVEL_DETECTED = "impossible_travel_detected"
    GEO_MISMATCH_DETECTED = "geo_mismatch_detected"
    AFTER_FAILURE_BURST = "after_failure_burst"
    IP_PASSWORD_SPRAYING = "ip_password_spraying"
    PRIVILEGED_ACCOUNT = "privileged_account"


class AuthenticationOutcome(Enum):
    """Authentication outcome values for tracking login results"""

    SUCCESS = "success"  # User's credentials were valid (default)
    FAILED = "failed"  # User's credentials were invalid
    PENDING = "pending"  # Pre-auth check, outcome not yet known


@dataclass
class LoginCheck:
    """Response from the LoginLlama API"""

    status: str
    message: str
    codes: List[Union[LoginCheckStatus, str]]
    risk_score: int
    environment: str
    authentication_outcome: Optional[str] = None
    meta: Optional[Dict[str, Any]] = None
    error: Optional[str] = None


def verify_webhook_signature(
    payload: Union[str, bytes],
    signature: Optional[str],
    secret: str,
) -> bool:
    """
    Verify the X-LoginLlama-Signature header using HMAC-SHA256 and constant-time compare

    Args:
        payload: Webhook payload
        signature: X-LoginLlama-Signature header value
        secret: Webhook secret from LoginLlama dashboard

    Returns:
        True if signature is valid
    """
    if not signature or not secret:
        return False

    if isinstance(payload, str):
        payload = payload.encode()

    expected_signature = hmac.new(
        secret.encode(),
        payload,
        hashlib.sha256,
    ).hexdigest()

    return hmac.compare_digest(signature, expected_signature)


class LoginLlama:
    """LoginLlama client for detecting suspicious login attempts"""

    def __init__(
        self,
        api_token: Optional[str] = None,
        base_url: Optional[str] = None,
        on_unavailable: str = "open",
    ):
        """
        Create a new LoginLlama client

        Args:
            api_token: API key (defaults to LOGINLLAMA_API_KEY env var)
            base_url: Base URL for API (defaults to https://loginllama.app/api/v1)
            on_unavailable: what check() returns when LoginLlama can't be
                reached (timeout, DNS, connection refused, 5xx).
                - "open" (default): risk_score 0, so the login goes ahead.
                  An outage on our end never locks your users out.
                - "closed": risk_score 10 (max), so a typical
                  `risk_score > 5` check blocks the login instead. Pick
                  this only if a false block is safer for you than a false
                  pass — status is "unavailable" either way, so you can
                  also branch on that directly instead of using this flag.
        """
        self.token = api_token or os.getenv("LOGINLLAMA_API_KEY")
        if not self.token:
            raise ValueError("LOGINLLAMA_API_KEY is required")
        self.api = Api(
            {"X-API-KEY": self.token}, base_url or API_ENDPOINT, on_unavailable
        )

    def check(
        self,
        identity_key: str,
        *,
        ip_address: Optional[str] = None,
        user_agent: Optional[str] = None,
        email_address: Optional[str] = None,
        geo_country: Optional[str] = None,
        geo_city: Optional[str] = None,
        user_time_of_day: Optional[str] = None,
        authentication_outcome: Optional[Union[str, AuthenticationOutcome]] = None,
        privileged: bool = False,
        request: Optional[Any] = None,
    ) -> LoginCheck:
        """
        Check a login attempt for suspicious activity

        IP address and User-Agent are automatically detected from:
        1. Explicit overrides in parameters
        2. Explicit request object
        3. Context (if middleware is used)

        Args:
            identity_key: User identifier (email, username, user ID, etc.)
            ip_address: Override auto-detected IP address
            user_agent: Override auto-detected User-Agent
            email_address: User's email for notifications
            geo_country: Country name or ISO code
            geo_city: City name
            user_time_of_day: User's local time in HH:mm format
            authentication_outcome: Customer's authentication outcome:
                - 'success' (default): User's credentials were valid
                - 'failed': User's credentials were invalid
                - 'pending': Pre-auth check, outcome not yet known
            privileged: True for admins and other accounts that would hurt
                most if taken over. Any risk signal on them counts for more,
                and they get 3 failed attempts before a burst rather than 10.
            request: Framework request object for explicit extraction

        Returns:
            LoginCheck object with status, risk_score, and codes

        Raises:
            ValueError: If identity_key is missing or context cannot be detected

        Examples:
            # Auto-detect from context (middleware)
            result = loginllama.check('user@example.com')

            # Explicit request passing
            @app.route('/login', methods=['POST'])
            def login():
                result = loginllama.check(
                    request.form['email'],
                    request=request
                )

            # Manual override
            result = loginllama.check(
                'user@example.com',
                ip_address='1.2.3.4',
                user_agent='Custom/1.0'
            )

            # Pre-auth check
            result = loginllama.check(
                email,
                authentication_outcome='pending',
                request=request
            )
        """
        if not identity_key:
            raise ValueError("identity_key is required")

        # Extract IP and User-Agent with priority fallback
        final_ip: Optional[str] = ip_address
        final_ua: Optional[str] = user_agent

        # Priority 1: Explicit overrides (already set)

        # Priority 2: Extract from explicit request
        if request and (not final_ip or not final_ua):
            if not final_ip:
                final_ip = IPExtractor.extract(request)
            if not final_ua:
                final_ua = self._extract_user_agent(request)

        # Priority 3: Check context (from middleware)
        if not final_ip or not final_ua:
            context = ContextDetector.get_context()
            if context:
                if not final_ip:
                    final_ip = context.ip_address
                if not final_ua:
                    final_ua = context.user_agent

        # Validation
        if not final_ip:
            raise ValueError(
                "ip_address could not be detected. "
                "Pass ip_address= or request= explicitly, "
                "or use the middleware() function."
            )
        if not final_ua:
            raise ValueError(
                "user_agent could not be detected. "
                "Pass user_agent= or request= explicitly, "
                "or use the middleware() function."
            )

        # Convert AuthenticationOutcome enum to string if needed
        auth_outcome_str: Optional[str] = None
        if authentication_outcome is not None:
            if isinstance(authentication_outcome, AuthenticationOutcome):
                auth_outcome_str = authentication_outcome.value
            else:
                auth_outcome_str = authentication_outcome

        # Make API call
        response = self.api.post(
            "/login/check",
            {
                "ip_address": final_ip,
                "user_agent": final_ua,
                "identity_key": identity_key,
                "email_address": email_address,
                "geo_country": geo_country,
                "geo_city": geo_city,
                "user_time_of_day": user_time_of_day,
                "authentication_outcome": auth_outcome_str,
                "privileged": privileged,
            },
        )

        # Parse response into LoginCheck
        codes: List[Union[LoginCheckStatus, str]] = []
        for code in response.get("codes", []):
            try:
                codes.append(LoginCheckStatus(code))
            except ValueError:
                codes.append(code)

        return LoginCheck(
            status=response.get("status"),
            message=response.get("message"),
            codes=codes,
            risk_score=response.get("risk_score", 0),
            environment=response.get("environment", "production"),
            authentication_outcome=response.get("authentication_outcome"),
            meta=response.get("meta"),
            error=response.get("error"),
        )

    def report_success(
        self,
        identity_key: str,
        *,
        ip_address: Optional[str] = None,
        user_agent: Optional[str] = None,
        email_address: Optional[str] = None,
        geo_country: Optional[str] = None,
        geo_city: Optional[str] = None,
        user_time_of_day: Optional[str] = None,
        privileged: bool = False,
        request: Optional[Any] = None,
    ) -> LoginCheck:
        """
        Report a successful authentication

        Use this after the user has successfully authenticated with your system.
        This is a convenience method equivalent to:
        `check(identity_key, authentication_outcome='success', ...)`

        Args:
            identity_key: User identifier (email, username, user ID, etc.)
            ip_address: Override auto-detected IP address
            user_agent: Override auto-detected User-Agent
            email_address: User's email for notifications
            geo_country: Country name or ISO code
            geo_city: City name
            user_time_of_day: User's local time in HH:mm format
            privileged: True for admins; see check()
            request: Framework request object for explicit extraction

        Returns:
            LoginCheck object with status, risk_score, and codes

        Examples:
            # After successful login
            auth_result = authenticate(email, password)
            if auth_result.success:
                loginllama.report_success(user.id, request=request)
        """
        return self.check(
            identity_key,
            ip_address=ip_address,
            user_agent=user_agent,
            email_address=email_address,
            geo_country=geo_country,
            geo_city=geo_city,
            user_time_of_day=user_time_of_day,
            privileged=privileged,
            authentication_outcome=AuthenticationOutcome.SUCCESS,
            request=request,
        )

    def report_failure(
        self,
        identity_key: str,
        *,
        ip_address: Optional[str] = None,
        user_agent: Optional[str] = None,
        email_address: Optional[str] = None,
        geo_country: Optional[str] = None,
        geo_city: Optional[str] = None,
        user_time_of_day: Optional[str] = None,
        privileged: bool = False,
        request: Optional[Any] = None,
    ) -> LoginCheck:
        """
        Report a failed authentication attempt

        Use this when the user's credentials are invalid (wrong password,
        MFA failed, etc.).
        This helps LoginLlama detect brute force and credential stuffing attacks.

        Args:
            identity_key: User identifier (email, username, user ID, etc.)
            ip_address: Override auto-detected IP address
            user_agent: Override auto-detected User-Agent
            email_address: User's email for notifications
            geo_country: Country name or ISO code
            geo_city: City name
            user_time_of_day: User's local time in HH:mm format
            privileged: True for admins; see check()
            request: Framework request object for explicit extraction

        Returns:
            LoginCheck object with status, risk_score, and codes

        Examples:
            # After failed login
            auth_result = authenticate(email, password)
            if not auth_result.success:
                loginllama.report_failure(email, request=request)
        """
        return self.check(
            identity_key,
            ip_address=ip_address,
            user_agent=user_agent,
            email_address=email_address,
            geo_country=geo_country,
            geo_city=geo_city,
            user_time_of_day=user_time_of_day,
            privileged=privileged,
            authentication_outcome=AuthenticationOutcome.FAILED,
            request=request,
        )

    def middleware(self):
        """
        Create middleware for Flask/Django/FastAPI to auto-capture request context

        This middleware stores request information in contextvars,
        allowing check() to automatically access IP and User-Agent.

        Returns:
            Middleware function appropriate for the framework

        Examples:
            # Flask
            app = Flask(__name__)
            loginllama = LoginLlama()

            @app.before_request
            def setup_loginllama():
                loginllama.middleware()()

            @app.route('/login', methods=['POST'])
            def login():
                result = loginllama.check(request.form['email'])
                # IP and User-Agent automatically detected

            # Django (middleware.py)
            from loginllama import LoginLlama

            loginllama = LoginLlama()

            class LoginLlamaMiddleware:
                def __init__(self, get_response):
                    self.get_response = get_response

                def __call__(self, request):
                    from loginllama.context_detector import ContextDetector
                    ContextDetector.set_context(request)
                    return self.get_response(request)

            # FastAPI
            from fastapi import FastAPI, Request

            app = FastAPI()
            loginllama = LoginLlama()

            @app.middleware("http")
            async def loginllama_middleware(request: Request, call_next):
                from loginllama.context_detector import ContextDetector
                ContextDetector.set_context(request)
                response = await call_next(request)
                return response
        """

        def flask_middleware():
            """Flask middleware using before_request"""
            from flask import request as flask_request

            ContextDetector.set_context(flask_request)

        return flask_middleware

    def _extract_user_agent(self, request: Any) -> Optional[str]:
        """Extract User-Agent from request"""
        if not request:
            return None

        # Django
        if hasattr(request, "META"):
            return request.META.get("HTTP_USER_AGENT")

        # Flask/FastAPI
        if hasattr(request, "headers"):
            return request.headers.get("User-Agent") or request.headers.get(
                "user-agent"
            )

        return None

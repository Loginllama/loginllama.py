# LoginLlama Python Client

Official Python SDK for [LoginLlama](https://loginllama.app) - AI-powered login security and fraud detection.

## Features

- **Automatic Context Detection**: Auto-detects IP address and User-Agent from Flask, Django, FastAPI, and other frameworks
- **Configurable IP Source**: Socket address by default, or a trusted proxy header you choose with `ip_source`
- **Middleware Support**: Drop-in middleware for Flask, Django, and FastAPI
- **Type Hints**: Fully typed for excellent IDE support
- **Webhook Verification**: Built-in HMAC signature verification

## Installation

```bash
pip install loginllama
```

Or with [uv](https://github.com/astral-sh/uv):

```bash
uv pip install loginllama
```

Requires Python 3.11 or higher.

## Quick Start

### With Middleware (Recommended)

The simplest way to use LoginLlama is with the middleware pattern, which automatically captures request context:

```python
from loginllama import LoginLlama
from flask import Flask, request, jsonify

app = Flask(__name__)
loginllama = LoginLlama(api_token='your-api-key')

# Add middleware to auto-capture request context
@app.before_request
def setup_loginllama():
    loginllama.middleware()()

@app.route('/login', methods=['POST'])
def login():
    user = verify_password(request.form['email'], request.form['password'])
    if not user:
        return jsonify({'error': 'Invalid credentials'}), 401

    # IP, User-Agent and the browser's X-LoginLlama-Client header are read
    # automatically. check() fails open on outages: recommended_action is
    # 'allow' when LoginLlama can't be reached. A bad key raises.
    result = loginllama.check(user.id, session_id=session.sid)

    if result.recommended_action == 'step_up':
        # A second factor if they have one, an emailed code if not.
        return ask_for_second_factor(user)
    if result.recommended_action == 'deny':
        # Don't say why. It tells an attacker what to change.
        return jsonify({'error': 'Those details did not work.'}), 401

    return jsonify({'success': True})
```

`recommended_action` is `allow` for a score of 0 to 5, `step_up` for 6 and 7,
and `deny` for 8 and up. LoginLlama emails the user about 3 to 5 itself.

### Send the device and time zone from the browser

Your server sees the IP and the user agent. Only the browser knows which
machine it is and what its clock says, which tells apart two laptops running
Chrome on Windows and catches a VPN no list knows. In the browser, use the
JavaScript helper from the `loginllama` npm package:

```javascript
import { collectClientContext } from 'loginllama/browser';

await fetch('/login', {
  method: 'POST',
  headers: { 'X-LoginLlama-Client': await collectClientContext() },
  body: new FormData(form)
});
```

`check()` reads the header from the request. With a plain HTML form, put the
value in a hidden field and pass it on:
`loginllama.check(user.id, client_context=request.form['loginllama_client'])`.
The values come from the user's browser, so the SDK drops anything malformed
rather than send it.

### Without Middleware

If you prefer not to use middleware, you can pass the request explicitly:

```python
result = loginllama.check(
    request.form['email'],
    request=request
)
```

Or provide IP and User-Agent manually:

```python
result = loginllama.check(
    'user@example.com',
    ip_address='203.0.113.42',
    user_agent='Mozilla/5.0 (Windows NT 10.0; Win64; x64)...'
)
```

## Framework Examples

### Flask

```python
from flask import Flask, request, jsonify
from loginllama import LoginLlama

app = Flask(__name__)
loginllama = LoginLlama()  # Uses LOGINLLAMA_API_KEY env var

# Use middleware for automatic detection
@app.before_request
def setup_loginllama():
    loginllama.middleware()()

@app.route('/login', methods=['POST'])
def login():
    result = loginllama.check(
        request.form['email'],
        geo_country='US',
        geo_city='San Francisco'
    )

    if result.recommended_action != 'allow':
        return jsonify({'error': 'Suspicious login'}), 403

    return jsonify({'success': True})
```

### Django

```python
from django.http import JsonResponse
from django.views.decorators.csrf import csrf_exempt
from loginllama import LoginLlama

loginllama = LoginLlama()

@csrf_exempt
def login_view(request):
    if request.method == 'POST':
        email = request.POST.get('email')

        # Pass request explicitly for auto-detection
        result = loginllama.check(email, request=request)

        if result.recommended_action != 'allow':
            return JsonResponse(
                {'error': 'Suspicious login'},
                status=403
            )

        return JsonResponse({'success': True})

    return JsonResponse({'error': 'Method not allowed'}, status=405)
```

### FastAPI

```python
from fastapi import FastAPI, Request, HTTPException
from loginllama import LoginLlama
from pydantic import BaseModel

app = FastAPI()
loginllama = LoginLlama()

class LoginRequest(BaseModel):
    email: str
    password: str

@app.post('/login')
async def login(login_data: LoginRequest, request: Request):
    # Pass request explicitly for auto-detection
    result = loginllama.check(
        login_data.email,
        request=request
    )

    if result.recommended_action != 'allow':
        raise HTTPException(
            status_code=403,
            detail='Suspicious login detected'
        )

    return {'success': True}
```

## API Reference

### `LoginLlama(api_token=None, base_url=None, on_unavailable="open")`

Create a new LoginLlama client.

**Parameters:**
- `api_token` (optional): Your API key. Defaults to `LOGINLLAMA_API_KEY` environment variable
- `base_url` (optional): Custom API endpoint for testing
- `on_unavailable` (optional): `"open"` (default) or `"closed"` — what `check()` returns when LoginLlama can't be reached. See "Outages fail open" below

```python
from loginllama import LoginLlama

loginllama = LoginLlama(api_token='your-api-key')
```

### `loginllama.check(identity_key, **options)`

Check a login attempt for suspicious activity.

**Parameters:**
- `identity_key` (required): User identifier (email, username, user ID, etc.)
- `ip_address` (optional): Override auto-detected IP address
- `user_agent` (optional): Override auto-detected User-Agent
- `request` (optional): Explicit request object (Flask, Django, FastAPI)
- `email_address` (optional): User's email address for additional verification
- `geo_country` (optional): ISO country code (e.g., 'US', 'GB')
- `geo_city` (optional): City name for additional context
- `user_time_of_day` (optional): Time of login attempt
- `privileged` (optional): `True` for admins and other accounts that would hurt most if taken over. Any risk signal on them counts for more, and they get 3 failed attempts before a burst rather than 10
- `session_id` (optional): your session's id. Hashed with SHA-256 before it is sent, so later events can be joined to this login
- `client_context` (optional): the value from `collectClientContext()`, if it came in the body rather than the `X-LoginLlama-Client` header
- `device_id` (optional): a device id you already have, such as a mobile app install id
- `timezone` (optional): the browser's IANA time zone, if you collect it yourself

**Returns:** `LoginCheck` object

```python
class LoginCheck:
    status: str  # 'success', 'error' or 'unavailable'
    message: str
    codes: List[LoginCheckStatus]
    risk_score: int  # 0-10 scale
    recommended_action: Optional[str]  # 'allow', 'step_up' or 'deny'
    environment: str
    meta: Optional[dict]
```

**Detection Priority:**
1. Explicit `ip_address` and `user_agent` keyword arguments
2. Extract from `request` object if provided
3. Use context from middleware (if used)

**Examples:**

```python
# Auto-detect from middleware context
result = loginllama.check('user@example.com')

# Pass request explicitly
result = loginllama.check('user@example.com', request=request)

# Manual override
result = loginllama.check(
    'user@example.com',
    ip_address='203.0.113.42',
    user_agent='Mozilla/5.0...'
)

# With additional context
result = loginllama.check(
    'user@example.com',
    email_address='user@example.com',
    geo_country='US',
    geo_city='San Francisco'
)
```

### `loginllama.middleware()`

Returns middleware function that automatically captures request context using `contextvars`.

**Flask:**
```python
@app.before_request
def setup_loginllama():
    loginllama.middleware()()
```

**Django (middleware class):**
```python
class LoginLlamaMiddleware:
    def __init__(self, get_response):
        self.get_response = get_response
        self.loginllama = LoginLlama()

    def __call__(self, request):
        self.loginllama.middleware()(request)
        return self.get_response(request)
```

**FastAPI:**
```python
@app.middleware("http")
async def loginllama_middleware(request: Request, call_next):
    loginllama.middleware()(request)
    response = await call_next(request)
    return response
```

### `verify_webhook_signature(payload, signature, secret, timestamp)`

Verify a webhook. The signature is HMAC-SHA256 of `<timestamp>.<raw body>`,
compared in constant time. A delivery more than five minutes old is refused,
so a captured one can't be replayed.

**Parameters:**
- `payload`: Raw webhook body (bytes or str), exactly as received
- `signature`: Value from `X-LoginLlama-Signature` header
- `secret`: Webhook secret from LoginLlama dashboard
- `timestamp`: Value from `X-LoginLlama-Timestamp` header
- `tolerance_seconds` (optional): how old a delivery may be (default 300)

**Returns:** `bool`

```python
from loginllama import verify_webhook_signature
from flask import Flask, request

app = Flask(__name__)

@app.route('/webhook', methods=['POST'])
def webhook():
    payload = request.get_data()
    signature = request.headers.get('X-LoginLlama-Signature')
    timestamp = request.headers.get('X-LoginLlama-Timestamp')

    if not verify_webhook_signature(
        payload, signature, os.environ['WEBHOOK_SECRET'], timestamp
    ):
        return 'Invalid signature', 401

    event = request.get_json()
    # Handle event...
    return 'ok', 200
```

## Login Status Codes

The SDK exports a `LoginCheckStatus` enum with all possible status codes:

```python
from loginllama import LoginCheckStatus

# Example status codes:
LoginCheckStatus.VALID
LoginCheckStatus.IP_ADDRESS_SUSPICIOUS
LoginCheckStatus.KNOWN_BOT
LoginCheckStatus.IMPOSSIBLE_TRAVEL_DETECTED
LoginCheckStatus.NEW_LOGIN_LOCATION
# ... and more
```

## Error Handling

The SDK will raise exceptions if required parameters are missing:

```python
try:
    result = loginllama.check('user@example.com')
except ValueError as error:
    if 'IP address could not be detected' in str(error):
        # No IP available - pass ip_address or request explicitly
        # or use middleware()
        pass
except Exception:
    # Anything else is a real error, such as a bad API key. Let it reach
    # your error handler instead of treating it as a successful check.
    raise
```

**Outages fail open by default.** If LoginLlama cannot be reached within 2
seconds, or answers with a server error, `check()` returns
`status='unavailable'` and `risk_score=0` instead of raising. Code that
branches on `risk_score`, or on `status == 'error'`, lets the login through,
so an outage on our end never blocks a real user. A 4xx, such as a bad API
key or an exhausted quota, still raises `requests.HTTPError`.

If a false block is safer for your users than a false pass, pass
`on_unavailable="closed"` to `LoginLlama(...)`: the same outage then returns
`risk_score=10` instead, so a typical risk-score check blocks the login.
Most teams should leave this on `"open"` — it's what makes an integration
with us survive our outages rather than inherit them.

## IP Detection

The SDK reads the visitor IP from the TCP connection by default (`REMOTE_ADDR`, `request.client.host`). Forwarding headers such as `X-Forwarded-For` are written by the visitor, so the SDK ignores them unless you say which one your proxy controls with `ip_source`:

```python
LoginLlama(ip_source="cloudflare")  # CF-Connecting-IP
LoginLlama(ip_source="vercel")  # X-Real-IP
LoginLlama(ip_source="fly")  # Fly-Client-IP
LoginLlama(ip_source={"header": "X-My-Client-IP"})
LoginLlama(ip_source={"trusted_proxies": 1})  # X-Forwarded-For, counted from the right
```

- `"socket"` (default): the connection peer. Behind a proxy this is the proxy's address, which the API flags as a private network in `meta.warnings`.
- A named source or `{"header": ...}` reads one header. Use one only when your proxy overwrites it.
- `{"trusted_proxies": N}` takes the Nth entry from the right of `X-Forwarded-For`, so the entries a visitor typed on the left are never read.

## Type Hints

The SDK is fully typed with type hints:

```python
from loginllama import (
    LoginLlama,
    LoginCheck,
    LoginCheckStatus,
    verify_webhook_signature
)
```

## Contributing

Contributions are welcome! Please open an issue or submit a pull request on [GitHub](https://github.com/Loginllama/loginllama.py).

## License

MIT License

## Support

- Documentation: [loginllama.app/docs](https://loginllama.app/docs)
- Dashboard: [loginllama.app/dashboard](https://loginllama.app/dashboard)
- Issues: [GitHub Issues](https://github.com/Loginllama/loginllama.py/issues)

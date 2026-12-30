# Agent notes

LoginLlama Python SDK, published to PyPI as `loginllama`. Python 3.11 or higher (CI uses 3.12).
uv only (`uv.lock`). No mise file.

## Commands

- Install: `uv venv && uv sync --extra dev`
- Test: `uv run pytest` (fails below 75% line coverage)
- One file: `uv run pytest --no-cov tests/test_api.py` (without `--no-cov` the coverage gate fails on a partial run)
- Lint: `uv run ruff check .`
- Format check: `uv run ruff format --check .`; fix with `uv run ruff format .`
- Build: `uv build`. There is no separate typecheck step.

## Rules

- PR titles must be conventional commits (`feat:`, `fix:`, `chore:`, ...). CI validates them.
- release-please owns `version` in `pyproject.toml`, `CHANGELOG.md` and `.release-please-manifest.json`. Never edit them by hand.
- The `test` and `betterleaks` checks must pass. `test` runs ruff check, ruff format check and pytest with coverage.
- Public API is semver. Do not rename or remove names exported from `loginllama/__init__.py` without a `feat!:` or `fix!:` title.
- `Api.post()` in `loginllama/api.py` fails open: connection errors, timeouts, 5xx responses and non-JSON bodies return `status: unavailable`, `risk_score: 0`, `recommended_action: allow`. A 4xx still raises, because a bad key or exhausted quota is a real answer.
- The client sends the `X-API-KEY` header to `https://loginllama.app/api/v1` (override with `LOGINLLAMA_API_BASE_URL` or `base_url`).
- Never log or send raw passwords. The SDK takes a user identifier, IP and User-Agent only.
- HTTP is mocked with `requests-mock`. Tests never call the real API.

## Layout

- `loginllama/loginllama.py`: `LoginLlama` client and `check()`
- `loginllama/api.py`: HTTP wrapper, timeout, fail-open
- `loginllama/context_detector.py`, `ip_extractor.py`, `client_context.py`: request context detection
- `tests/`: pytest suite, one file per module
- `docs/ci.md`: what CI gates run

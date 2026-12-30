# Changelog

## [4.1.0](https://github.com/Loginllama/loginllama.py/compare/v4.0.1...v4.1.0) (2026-12-30)


### Features

* **security:** opt-in fail-closed mode (balanced, default unchanged) ([#79](https://github.com/Loginllama/loginllama.py/issues/79)) ([caa726c](https://github.com/Loginllama/loginllama.py/commit/caa726c3a824fb3ae9567f267e9b9368351af252))


### Bug Fixes

* **package:** add project URLs pointing at the Loginllama org ([#77](https://github.com/Loginllama/loginllama.py/issues/77)) ([c28177b](https://github.com/Loginllama/loginllama.py/commit/c28177b7edb460eea11dba7cbad1a641243c0d1c))

## [4.0.1](https://github.com/Loginllama/loginllama.py/compare/v4.0.0...v4.0.1) (2026-12-28)


### Other Changes

* **deps:** bump googleapis/release-please-action from 5.0.3 to 5.0.4 ([#74](https://github.com/Loginllama/loginllama.py/issues/74)) ([2ecacbb](https://github.com/Loginllama/loginllama.py/commit/2ecacbbc43e9ea730dc925500bc245fd90a24150))
* **deps:** bump ruff ([#75](https://github.com/Loginllama/loginllama.py/issues/75)) ([5988fdd](https://github.com/Loginllama/loginllama.py/commit/5988fdd74238964fe7a8a45c4c180f5c144c8aac))

## [4.0.0](https://github.com/Loginllama/loginllama.py/compare/v3.2.2...v4.0.0) (2026-12-24)


### ⚠ BREAKING CHANGES

* stop trusting the first X-Forwarded-For entry ([#73](https://github.com/Loginllama/loginllama.py/issues/73))
* verify_webhook_signature(payload, signature, secret) now needs the X-LoginLlama-Timestamp header as a fourth argument, and returns False without it.

### Features

* recommended action, browser device context, and timestamped webhook signatures ([#65](https://github.com/Loginllama/loginllama.py/issues/65)) ([34f4dc0](https://github.com/Loginllama/loginllama.py/commit/34f4dc01bf27872a2400cbeae45fd18a2455abc6))


### Bug Fixes

* stop trusting the first X-Forwarded-For entry ([#73](https://github.com/Loginllama/loginllama.py/issues/73)) ([fd5f7f0](https://github.com/Loginllama/loginllama.py/commit/fd5f7f0237d2539415d19827c7105ae2f87aeb7f))


### Other Changes

* **deps:** bump astral-sh/setup-uv from 10.4.0 to 10.4.2 ([#63](https://github.com/Loginllama/loginllama.py/issues/63)) ([5f0fc8a](https://github.com/Loginllama/loginllama.py/commit/5f0fc8a3c328f5e9ba418076dab7bf83a675cc3c))
* **deps:** bump googleapis/release-please-action from 5.0.0 to 5.0.3 ([#68](https://github.com/Loginllama/loginllama.py/issues/68)) ([876339d](https://github.com/Loginllama/loginllama.py/commit/876339d27d35144a72d541d2c7a60f49a7651d49))
* **deps:** bump the minor-and-patch group with 2 updates ([#70](https://github.com/Loginllama/loginllama.py/issues/70)) ([75d0c7a](https://github.com/Loginllama/loginllama.py/commit/75d0c7a7865d4c001688c0f218c1564a97aa4ec3))

## [3.2.2](https://github.com/Loginllama/loginllama.py/compare/v3.2.1...v3.2.2) (2026-12-16)


### Bug Fixes

* read the API's JSON:API answer, so checks stop scoring 0 ([#64](https://github.com/Loginllama/loginllama.py/issues/64)) ([4b9e169](https://github.com/Loginllama/loginllama.py/commit/4b9e169d05e59b368763e4ef23d13f62ecfc5c99))

## [3.2.1](https://github.com/Loginllama/loginllama.py/compare/v3.2.0...v3.2.1) (2026-11-30)


### Other Changes

* **deps:** bump amannn/action-semantic-pull-request ([#56](https://github.com/Loginllama/loginllama.py/issues/56)) ([80b5946](https://github.com/Loginllama/loginllama.py/commit/80b594662c0e7090d9ad11e34fe991019ece01ad))
* **deps:** bump astral-sh/setup-uv from 10.3.3 to 10.4.0 ([#57](https://github.com/Loginllama/loginllama.py/issues/57)) ([4eae8d8](https://github.com/Loginllama/loginllama.py/commit/4eae8d8d4ba435b79553d1d558a4097c4b2a56ad))

## [3.2.0](https://github.com/Loginllama/loginllama.py/compare/v3.1.0...v3.2.0) (2026-11-17)


### Features

* send privileged for admin accounts ([#45](https://github.com/Loginllama/loginllama.py/issues/45)) ([719919d](https://github.com/Loginllama/loginllama.py/commit/719919d1349d85771b4ea648e27f6707ae09d339))


### Other Changes

* **deps:** bump actions/checkout from 4.4.0 to 7.0.1 ([#51](https://github.com/Loginllama/loginllama.py/issues/51)) ([cde6a74](https://github.com/Loginllama/loginllama.py/commit/cde6a74d7f52e45a966bb88f7e22670067481ce5))
* **deps:** bump actions/setup-python from 5.6.0 to 7.1.0 ([#48](https://github.com/Loginllama/loginllama.py/issues/48)) ([71e49a5](https://github.com/Loginllama/loginllama.py/commit/71e49a5bfb88302a977ae0bc67fe5f9b7c9ef4b8))
* **deps:** bump actions/upload-artifact from 4.6.2 to 7.0.2 ([#50](https://github.com/Loginllama/loginllama.py/issues/50)) ([ff00bcb](https://github.com/Loginllama/loginllama.py/commit/ff00bcbe57a05aa1c7b55c2c4458b436c03a72fd))
* **deps:** bump amannn/action-semantic-pull-request ([#52](https://github.com/Loginllama/loginllama.py/issues/52)) ([4596b47](https://github.com/Loginllama/loginllama.py/commit/4596b4773a1b4b6da217e13e4d8d10ae630b4b7f))
* **deps:** bump astral-sh/setup-uv from 3.2.4 to 10.3.3 ([#49](https://github.com/Loginllama/loginllama.py/issues/49)) ([bbdb889](https://github.com/Loginllama/loginllama.py/commit/bbdb889d31c77d67e9ca7a87463e2004bb8ad8cf))
* **deps:** bump certifi from 2025.11.12 to 2026.10.19 ([#42](https://github.com/Loginllama/loginllama.py/issues/42)) ([f231504](https://github.com/Loginllama/loginllama.py/commit/f231504f10a48d55327b536b01af106fb5b1e167))

## [3.1.0](https://github.com/joshghent/loginllama.py/compare/v3.0.0...v3.1.0) (2026-11-03)


### Features

* fail open when LoginLlama cannot be reached ([#43](https://github.com/joshghent/loginllama.py/issues/43)) ([f80ffed](https://github.com/joshghent/loginllama.py/commit/f80ffed2e2d2df06c94210351642dee9e8eab266))

# Changelog

## [0.17.0](https://github.com/dev-creations/baoan.io/compare/v0.16.0...v0.17.0) (2026-12-29)


### Features

* **cli:** add Homebrew, Scoop, and npm release publishing ([6571320](https://github.com/dev-creations/baoan.io/commit/65713204e712f633f0313338373c656c19d31512))

## [0.16.0](https://github.com/dev-creations/baoan.io/compare/v0.15.0...v0.16.0) (2026-12-22)


### Features

* **ui:** add Sentinel Gate brand logo, favicons, and web manifest ([8ce372f](https://github.com/dev-creations/baoan.io/commit/8ce372f4bc4d137106bfc50ddcd547a7ae3081b1))

## [0.15.0](https://github.com/dev-creations/baoan.io/compare/v0.14.0...v0.15.0) (2026-12-22)


### Features

* **security:** enforce RBAC and MCP zero-secret-read via PostgreSQL RLS ([6f7a6d2](https://github.com/dev-creations/baoan.io/commit/6f7a6d2dbe08f7f5928e740f3ddc9fcc754fc999))


### Bug Fixes

* **security:** harden RLS role escalation checks and managed Postgres compatibility ([b5131b5](https://github.com/dev-creations/baoan.io/commit/b5131b5ced34b87180a92da4e356e75cbb124ad7))

## [0.14.0](https://github.com/dev-creations/baoan.io/compare/v0.13.0...v0.14.0) (2026-12-22)


### Features

* **ui:** show Coolify environment options only when a Coolify sync is configured ([efb5651](https://github.com/dev-creations/baoan.io/commit/efb565131bcfa2a968ea8fb4ec99a93003c6cc6a))

## [0.13.0](https://github.com/dev-creations/baoan.io/compare/v0.12.0...v0.13.0) (2026-12-22)


### Features

* **sso:** add enterprise SSO policies, env-lock UI, and claim role mapping ([0384d03](https://github.com/dev-creations/baoan.io/commit/0384d03cd1474f3331b41fb63845de688afd4664))
* **sso:** add native Microsoft Entra ID (Azure AD) OIDC v2.0 provider ([b571d6a](https://github.com/dev-creations/baoan.io/commit/b571d6a486f82e933ac352867bdde77e4c4caf18))
* **ui:** improve mobile navigation, action grouping, and responsive spacing ([43f3ecd](https://github.com/dev-creations/baoan.io/commit/43f3ecdc558df23a17cbd11b5b4625cf0991945a))

## [0.12.0](https://github.com/dev-creations/baoan.io/compare/v0.11.0...v0.12.0) (2026-12-22)


### Features

* add topbar project switcher, zero-secret-read MCP service, and sliding-window sessions ([6840854](https://github.com/dev-creations/baoan.io/commit/68408542f80fa17ccb854b8cf388ba879201f245))

## [0.11.0](https://github.com/dev-creations/baoan.io/compare/v0.10.0...v0.11.0) (2026-12-22)


### Features

* **vault,sync,ui:** add build/runtime secret scopes and unsaved drawer guard ([c654a84](https://github.com/dev-creations/baoan.io/commit/c654a849b3d7d1af6cd3191eb43e6225d172fc35))

## [0.10.0](https://github.com/dev-creations/baoan.io/compare/v0.9.1...v0.10.0) (2026-12-22)


### Features

* add gitlab ci sync, secret read auditing, project nav split, and global default environments ([c18c2ae](https://github.com/dev-creations/baoan.io/commit/c18c2aeca1fcea1bf069d5b24767409f30ca614d))

## [0.9.1](https://github.com/dev-creations/baoan.io/compare/v0.9.0...v0.9.1) (2026-12-21)


### Bug Fixes

* **radar:** fix scanner /tmp permissions and clarify private repo token and webhook setup ([f1da404](https://github.com/dev-creations/baoan.io/commit/f1da4046a843751faf310496a61c9ffecb3e8fbd))
* **sync:** support organization-wide Coolify team tokens and per-environment targets ([1cc4cb6](https://github.com/dev-creations/baoan.io/commit/1cc4cb6036a684c3195150bdc4a86ff0d5cb4041))

## [0.9.0](https://github.com/dev-creations/baoan.io/compare/v0.8.0...v0.9.0) (2026-12-21)


### Features

* **auth:** allow first-owner SSO setup and add BAOAN_DISABLE_LOCAL_REGISTRATION ([716ad96](https://github.com/dev-creations/baoan.io/commit/716ad9619496fe19d1d47232635064ece0db5717))

## [0.8.0](https://github.com/dev-creations/baoan.io/compare/v0.7.0...v0.8.0) (2026-12-21)


### Features

* **auth,ui:** add owner role, user profile, multi-provider SSO, and permalink routing ([a5ad3d2](https://github.com/dev-creations/baoan.io/commit/a5ad3d2141261f31e35d842e0b31604d85207005))
* **mail,auth,radar:** add SMTP delivery, password reset, invite emails, and security alert notifications ([d69e1bd](https://github.com/dev-creations/baoan.io/commit/d69e1bd34d2d8d8ec3366a91ac6fb7c19840048e))
* **security,ui:** add 2FA TOTP, active sessions, team invites, private Radar repos, inline editing, and master-key rotation ([bfb3322](https://github.com/dev-creations/baoan.io/commit/bfb3322280bdc4c27ab134db82786a58ee4f039a))


### Bug Fixes

* **ui:** add proper chevron padding and custom styling to select dropdowns ([e3693c6](https://github.com/dev-creations/baoan.io/commit/e3693c662c231b76532724362c29aa81c0cade5b))

## [0.7.0](https://github.com/dev-creations/baoan.io/compare/v0.6.0...v0.7.0) (2026-12-20)


### Features

* **ci:** publish multi-platform CLI binaries, Postgres 19 CI tests, and security scans ([69d8b01](https://github.com/dev-creations/baoan.io/commit/69d8b01213c7c97ba983b6be3c2a4c8f0d8c30ea))


### Bug Fixes

* **worker:** recover stuck background jobs and prune expired sessions ([892e7c2](https://github.com/dev-creations/baoan.io/commit/892e7c28aefafe95ca3050b39c18a2315bbb2114))

## [0.6.0](https://github.com/dev-creations/baoan.io/compare/v0.5.0...v0.6.0) (2026-12-20)


### Features

* **docker:** switch production to distroless and publish dedicated scanner image ([4bc60c8](https://github.com/dev-creations/baoan.io/commit/4bc60c8223010bb7892dab649af959c5366e5b95))

## [0.5.0](https://github.com/dev-creations/baoan.io/compare/v0.4.1...v0.5.0) (2026-12-20)


### Features

* **sandbox:** add switchable Docker sidecar and Kubernetes sandboxes ([656aab9](https://github.com/dev-creations/baoan.io/commit/656aab9cc052ad4610bf9fe950a028301184f25d))


### Bug Fixes

* **security:** harden auth, RBAC, proxy SSRF, radar scanner, and vault crypto ([f5ca0ae](https://github.com/dev-creations/baoan.io/commit/f5ca0ae1a34e1bf69556ab7e4b91b0f40a3bb3e9))

## [0.4.1](https://github.com/dev-creations/baoan.io/compare/v0.4.0...v0.4.1) (2026-12-20)


### Bug Fixes

* dockerfile deployments, update dependencies ([f7b3d1b](https://github.com/dev-creations/baoan.io/commit/f7b3d1bbfb71ce6ddc08953f00e10d655c3a6525))

## [0.4.0](https://github.com/dev-creations/baoan.io/compare/v0.3.0...v0.4.0) (2026-12-20)


### Features

* add Coolify sync provider, RBAC, security hardening, docs, and release pipeline ([6452c5a](https://github.com/dev-creations/baoan.io/commit/6452c5ab5fc54bbff39f9da6414853efda78028b))
* initial release of Baoan (Vault, Unlimited Syncs, Agent Vault, Radar, CLI, UI, Docker) ([650378d](https://github.com/dev-creations/baoan.io/commit/650378d1dc768f6799533a7e992560ad05224e0b))

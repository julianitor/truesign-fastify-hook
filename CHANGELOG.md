# Changelog

All notable changes to this project will be documented in this file. See [standard-version](https://github.com/conventional-changelog/standard-version) for commit guidelines.

## [6.0.0](https://github.com/julianitor/truesign-fastify-hook/compare/v5.0.2...v6.0.0) (2026-12-21)


### ⚠ BREAKING CHANGES

* `encryptionKey` is replaced by `encryptionKeys`: `gcm`, plus an optional `legacyCbc` that takes the key used until now. `decryptTruesignToken` and a custom `decryptFunction` receive that object instead of a single key.

### Features

* decrypt AES-256-GCM tokens alongside the legacy ones ([85fbc66](https://github.com/julianitor/truesign-fastify-hook/commit/85fbc66da74c55afb93f9053512d7b3118439c55))

### [5.0.2](https://github.com/julianitor/truesign-fastify-hook/compare/v5.0.1...v5.0.2) (2026-01-19)

### [5.0.1](https://github.com/julianitor/truesign-fastify-hook/compare/v5.0.0...v5.0.1) (2026-01-19)

### [4.0.1](https://github.com/julianitor/truesign-fastify-hook/compare/v4.0.0...v4.0.1) (2025-09-10)


### Bug Fixes

* Move prepublishOnly to prepare ([9f6bdac](https://github.com/julianitor/truesign-fastify-hook/commit/9f6bdacdff6eeb89fc3e39cf1fb5ff885e6a6fd3))
* Push tags on prepublish ([793476f](https://github.com/julianitor/truesign-fastify-hook/commit/793476fc944ec1e53882aea04763a28a0cebddf9))
* README.md version sync ([f79f204](https://github.com/julianitor/truesign-fastify-hook/commit/f79f204b69028a0529618586b522279deb57e94d))
* Running pack in dry mode before bumping version ([4849c71](https://github.com/julianitor/truesign-fastify-hook/commit/4849c71685dcad4ea346d0b7f198a3257066c31c))

## [4.0.0](https://github.com/julianitor/truesign-fastify-hook/compare/v3.2.1...v4.0.0) (2025-09-10)


### ⚠ BREAKING CHANGES

* `queryStringPath` removed in favor of `extractToken`.

### Features

* allow extracting TS token from headers ([85cdcc6](https://github.com/julianitor/truesign-fastify-hook/commit/85cdcc6916d8e0c38ed399250270e12f9b577cd2))

### [3.2.1](https://github.com/julianitor/truesign-fastify-hook/compare/v3.2.0...v3.2.1) (2025-09-09)

## [3.1.0](https://github.com/julianitor/truesign-fastify-hook/compare/v3.0.1...v3.1.0) (2025-08-20)


### Features

* Add automatic CHANGELOG.md generation ([2fed72a](https://github.com/julianitor/truesign-fastify-hook/commit/2fed72ae8423cfd68d771cc257a4ea0d14832a4c))

### 2.0.2 (2025-05-27)

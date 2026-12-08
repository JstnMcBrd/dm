# Changelog

All notable changes to this project will be documented in this file.

The format is based on [Keep a Changelog](https://keepachangelog.com/en/1.1.0/),
and this project adheres to [Semantic Versioning](https://semver.org/spec/v2.0.0.html).

## [0.5.0] - 2026-12-08

### Changed

- **Breaking:** replace X25519 Diffie-Hellman with ML-KEM-768 key encapsulation ([#51](https://github.com/JstnMcBrd/dm/pull/51))
- **Breaking:** use separate keys to send and receive ([#51](https://github.com/JstnMcBrd/dm/pull/51))
- **Breaking:** replace random nonces with message counters ([#52](https://github.com/JstnMcBrd/dm/pull/52))
- Update dependencies ([#50](https://github.com/JstnMcBrd/dm/pull/50), [#53](https://github.com/JstnMcBrd/dm/pull/53), [#60](https://github.com/JstnMcBrd/dm/pull/60))

### Added

- Attest build provenance of release binaries ([#55](https://github.com/JstnMcBrd/dm/pull/55))
- Add limitations to README ([#59](https://github.com/JstnMcBrd/dm/pull/59))

### Removed

- **Breaking:** no longer send nonces before messages ([#52](https://github.com/JstnMcBrd/dm/pull/52))

### Fixed

- Fix possible message length truncation on 32-bit targets ([#54](https://github.com/JstnMcBrd/dm/pull/54))
- Wipe secrets from memory after use ([#58](https://github.com/JstnMcBrd/dm/pull/58))

## [0.4.0] - 2026-10-14

### Changed

- Several idiomatic Rust improvements ([#30](https://github.com/JstnMcBrd/dm/pull/30))
- Use Key type for symmetric key ([#42](https://github.com/JstnMcBrd/dm/pull/42))
- Update all dependencies ([#27](https://github.com/JstnMcBrd/dm/pull/27), [#33](https://github.com/JstnMcBrd/dm/pull/33), [#36](https://github.com/JstnMcBrd/dm/pull/36), [#38](https://github.com/JstnMcBrd/dm/pull/38))

### Added

- **Breaking:** exchange names automatically ([#31](https://github.com/JstnMcBrd/dm/pull/31))

### Fixed

- Fix data loss from ephemeral BufReader by using TcpStream directly ([#29](https://github.com/JstnMcBrd/dm/pull/29))
- Sanitize printed text to prevent terminal manipulation ([#43](https://github.com/JstnMcBrd/dm/pull/43))

## [0.3.0] - 2026-02-14

### Changed

- Refactor error handling to be more robust and idiomatic ([#17](https://github.com/JstnMcBrd/dm/pull/17))
- **Breaking:** generate random nonces instead of incrementing ([#18](https://github.com/JstnMcBrd/dm/pull/18))
- **Breaking:** send the nonce before each message ([#18](https://github.com/JstnMcBrd/dm/pull/18))
- Display and read IPv6 address and port together ([#20](https://github.com/JstnMcBrd/dm/pull/20))

### Added

- **Breaking:** add Diffie-Hellman key exchange with [`x25519-dalek`](https://crates.io/crates/x25519-dalek) ([#18](https://github.com/JstnMcBrd/dm/pull/18))
- **Breaking:** add HKDF key derivation with [`hkdf`](https://crates.io/crates/hkdf) and [`sha2`](https://crates.io/crates/sha2) ([#18](https://github.com/JstnMcBrd/dm/pull/18))
- **Breaking:** add symmetric encryption with [`chacha20poly1305`](https://crates.io/crates/chacha20poly1305) ([#18](https://github.com/JstnMcBrd/dm/pull/18))

### Removed

- **Breaking:** remove asymmetric encryption with deprecated [`sodiumoxide`](https://crates.io/crates/sodiumoxide) ([#18](https://github.com/JstnMcBrd/dm/pull/18))
- **Breaking:** remove username-ciphered key exchange and confirmation ([#18](https://github.com/JstnMcBrd/dm/pull/18))

### Fixed

- Move executable to root of zip file ([#16](https://github.com/JstnMcBrd/dm/pull/16))

## [0.2.0] - 2026-02-09

### Changed

- **Breaking:** use bitwise XOR for ciphertext ([#7](https://github.com/JstnMcBrd/dm/pull/7))
- Use idiomatic `use` paths ([#8](https://github.com/JstnMcBrd/dm/pull/8))

### Added

- Add a CHANGELOG file ([#11](https://github.com/JstnMcBrd/dm/pull/11))
- Add versioning section to README ([#11](https://github.com/JstnMcBrd/dm/pull/11))

### Fixed

- Bump local-ip-address from 0.6.9 to 0.6.10 to fix memory leak ([#10](https://github.com/JstnMcBrd/dm/pull/10))

## [0.1.0] - 2026-01-20

### Added

- Add code and README ([#1](https://github.com/JstnMcBrd/dm/pull/1))

[Unreleased]: https://github.com/JstnMcBrd/dm/compare/v0.5.0...HEAD
[0.5.0]: https://github.com/JstnMcBrd/dm/compare/v0.4.0...v0.5.0
[0.4.0]: https://github.com/JstnMcBrd/dm/compare/v0.3.0...v0.4.0
[0.3.0]: https://github.com/JstnMcBrd/dm/compare/v0.2.0...v0.3.0
[0.2.0]: https://github.com/JstnMcBrd/dm/compare/v0.1.0...v0.2.0
[0.1.0]: https://github.com/JstnMcBrd/dm/releases/tag/v0.1.0

## 0.1.2

- Security: vendored mbedTLS 4.1.0 → 4.1.2, the newest release of the 4.1
  long-term support branch. 4.1.1 and 4.1.2 fix 35 security advisories (13 + 22).
  Some of them are in the TLS 1.3 client code that this package uses, for
  example CVE-2026-115490 (a TLS client completes a TLS 1.3 handshake without
  secret keying material). See the mbedTLS 4.1.1 and 4.1.2 release notes.
- CI: the mbedtls-watch workflow compares against the newest release of the
  pinned branch (tag names `mbedtls-X.Y.Z`), so it reports new patch releases
  again.

## 0.1.1

- Build: no CMake deprecation warnings from the vendored mbedTLS and
  tf-psa-crypto. They still declare `cmake_minimum_required(VERSION 3.5.1)`,
  so `src/CMakeLists.txt` sets `CMAKE_POLICY_VERSION_MINIMUM` to 3.10 for them.
  CMake before 3.31 ignores this setting. No code change.

## 0.1.0

Initial release.

- TLS 1.3 external-PSK client sockets with forward secrecy (`psk_dhe_ke`).
- Async `TlsPskSocket` API (Dart owns a `dart:io` Socket; mbedTLS runs over
  in-memory BIO buffers — non-blocking).
- Self-contained: vendored mbedTLS v4.1.0, built from source per platform.
- Platforms: Linux (verified), Windows (wired), macOS (podspec, unverified).

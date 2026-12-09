# Changelog

All notable changes to this project are documented here.

The format is based on [Keep a Changelog](https://keepachangelog.com/en/1.1.0/),
and this project adheres to [Semantic Versioning](https://semver.org/spec/v2.0.0.html).

## [1.0.0] - 2026-12-09

Authentication-scheme coverage, graceful handling of every observed scenario,
automated interface setup and live progress feedback.

### Added
- HMAC-MD5 authentication support (RFC 5304): zeroed Authentication Value, no
  Key ID, 16-octet digest. The scheme (cleartext, HMAC-MD5, HMAC-SHA256) is
  auto-detected from the Authentication TLV.
- Cleartext authentication: the key is read straight from the TLV and displayed.
- Dictionary folder input: every file in the given folder is tried in turn; an
  empty or missing folder raises an error.
- Automated, Linux-only interface takeover (`prepare_interface`) batched into a
  single `sudo` call that reports the exact command on failure.
- `check_raw_caps()` startup check that explains the one-time `setcap` command
  when raw-socket capabilities are missing.
- Live status output: per-step messages, a listening countdown and an elapsed
  timer while recovering the key.

### Changed
- LLDP is now sent from a background thread, one frame at a time, and stops the
  instant the IS-IS Hello is captured (no more fixed 10-second wait).
- CLI usage is now `auto-sense-abuse <network interface> <dictionaries folder>`.

### Fixed
- No longer crashes on pure static IS-IS configs with no Fabric Attach /
  auto-sense payload; missing LLDP payloads are skipped.
- No longer crashes on unauthenticated IS-IS Hellos (no Authentication TLV).
- Auto-sense without authentication (NDP hellos, no IS-IS Hello) is detected and
  reported instead of timing out silently.

## [0.1.0] - 2026-10-25

First version confirmed working against a hardware device.

### Added
- LLDP switch impersonation: on the first LLDP PDU from the target, send a
  derived LLDP packet to trigger an IS-IS Hello (Auto-sense).
- Single-sniffer state machine capturing both LLDP and IS-IS in one thread,
  avoiding the race between sending the LLDP and catching the reply.
- IS-IS authentication key brute-force over a dictionary, using the RFC 5310
  HMAC-SHA256 construction (key preparation + both SHA-256 passes via the
  stdlib `hmac` module).
- Simple CLI: `auto-sense-abuse <network interface> <dictionary>`.
- Packet derivation helpers for MAC, IP, Fabric Attach payload and system-id.

### Known limitations
- SHA-256 authentication only; MD5 and no-auth are not yet handled.
- Forming the IS-IS adjacency from a virtual VOSS switch is out of scope.

[1.0.0]: https://github.com/yjosier/Auto-sense-abuse/releases/tag/v1.0.0
[0.1.0]: https://github.com/yjosier/Auto-sense-abuse/releases/tag/v0.1.0

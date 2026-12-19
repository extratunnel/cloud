# Changelog

All notable changes to ExtraTunnel Cloud. The format follows [Keep a Changelog](https://keepachangelog.com/en/1.1.0/). The Worker is deployed continuously, so releases are named by date (`2026.12.18`); the API version that clients see (`GET /v1`) changes only when the API does.

## [Unreleased]

- First public release of the source, as its own repository, with a self-hosting guide.
- `examples/redact_roundtrip.py`: a standard-library Python example that seals a sentence with `/v1/redact` and restores it with `/v1/reidentify`, with a `--base-url` flag for self-hosted Workers. Linked from the README's Install section.

## [2026.12.18]

### Changed
- In production, a test phone number signs in with the `TEST_CODE` secret; the code is returned in the answer only in local development (`DEV=1`).
- Examples and error messages use US test numbers.

## 2026.12.17

### Added
- App sign-in by phone or email, with SMS through Twilio Verify, MSG91 or Vonage (off until a provider is set).
- Device check-ins and posture reports for the ExtraTunnel apps.
- A threat-intel domain list built every 6 hours from public feeds whose licences allow commercial use ([INTEL_SOURCES.md](INTEL_SOURCES.md)).
- Email breach checks through Have I Been Pwned or XposedOrNot (off until a key is set).

## 2026.12.15

### Added
- One switch for protection across a workspace's AI tools, policy presets for 13 frameworks, and auditor tools (evidence export, the audit log).
- Context cues and a strict mode for detection.

### Fixed
- Restoring stand-ins that a model rewrote: other date formats, a card's last four digits, a name read off a stand-in email.
- Stand-ins that pass format checks: US Social Security numbers follow the area, group and serial rules; US ZIP codes keep their state's prefix.
- Loyalty, booking and reference ids without a cue word.
- Tool-call guard: mode `execute` (default) puts real values back for your own tools; mode `seal` keeps them sealed for third-party tools.
- Overlapping name pairs in detection.

## 2026.12.14

### Added
- First version: the detect, redact and reidentify API; the OpenAI- and Anthropic-compatible gateway with streaming; the MCP server; vaults with EU residency; signed, chained receipts; workspaces, roles, API keys and policies; and the console.

[Unreleased]: https://github.com/extratunnel/cloud/compare/v2026.12.18...HEAD
[2026.12.18]: https://github.com/extratunnel/cloud/releases/tag/v2026.12.18

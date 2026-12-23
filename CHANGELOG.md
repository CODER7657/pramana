# Changelog

All notable changes to this project are documented here.
The format follows [Keep a Changelog](https://keepachangelog.com/en/1.1.0/).

## [Unreleased]

### Added
- Simulated checkout on the demo site: one agent request, decided by AP2's checks alone and by
  PRAMANA, side by side. It is not part of the installed gate.
- `python -m bench.aip_run`: our recreations of the 14 attack scenarios AIP-Bench describes in
  public. Nine are outside what the gate can see, four are stopped in part, one is not stopped.

### Fixed
- Evidence ledger: two writers could take the same sequence number and break the chain.
  Appending is now one locked step, across threads and across processes on one machine.
- Evidence ledger: a write cut short by a crash made every later payment reject. The
  incomplete line is now moved to `<ledger>.torn` and the chain continues.

### Changed
- `JsonlStore` syncs each record to disk before a decision is returned, and reads only the
  last record when appending, so the cost no longer grows with the ledger.

## [1.0.0] - 2026-11-09

First tagged release: the deterministic verification gate for agent-initiated payments
(RBI E-mandate envelope as executable predicates, the obligation-coverage rule that
separates "checked and passed" from "never checked", and hash-chained evidence for every
verdict), with the live gate and playground.

### Added
- Live gate and playground deployed on Vercel (#1).
- `.gitattributes`: LF line endings in the repository, CRLF only for Windows
  scripts (#4).
- Standard repository files: changelog, `.editorconfig`, Dependabot and CodeQL
  configuration.

### Changed
- Playground restyled as a sober, professional console UI (#2).
- Playground header stays on one line on phones (#3).
- Dependabot leaves `pytest` to the pinned AP2 dependency (which requires
  `pytest==9.0.2`), so the Python update group resolves (#10).

[Unreleased]: https://github.com/CODER7657/pramana/compare/v1.0.0...HEAD
[1.0.0]: https://github.com/CODER7657/pramana/releases/tag/v1.0.0

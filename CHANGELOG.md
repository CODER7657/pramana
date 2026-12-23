# Changelog

All notable changes to this project are documented here.
The format follows [Keep a Changelog](https://keepachangelog.com/en/1.1.0/).

## [Unreleased]

### Added
- Simulated checkout on the demo site: one agent request, decided by AP2's checks alone and by
  PRAMANA, side by side. It is not part of the installed gate.
- `python -m bench.aip_run`: our recreations of the 14 attack scenarios AIP-Bench describes in
  public. Nine are outside what the gate can see.
- `Ap2Gate`: decides an AP2 payment from what was signed. It keeps the replay record and the
  running total itself, in a file that several processes on one machine can share, and compares
  every field of the payee. It refuses a mandate with any signed limit left out.
- `TrustedIssuers`: pinned issuer keys or trusted roots. It does not start without one, and it
  checks certificate dates and the right to issue.

- `POST /v1/ap2/decide` and `POST /v1/ap2/cancel`: `Ap2Gate` over HTTP.
- `PostgresState` (`pramana[postgres]`): gates on several machines share nonces and running totals.
- Certificate revocation lists for `TrustedIssuers` (`PRAMANA_CRLS`). Without a current, complete
  list from every issuer, the payment is refused.
- A rate limit per client, 600 requests a minute by default (`PRAMANA_RATE_PER_MINUTE`).
- A caller can choose the reservation id, so a hold can be cancelled when the answer was lost.
  Only the audience that made a hold can cancel it.
- API keys (`pramana keygen`, `PRAMANA_CLIENTS`). Only hashes are stored, and each key belongs to
  one audience.

### Security
- **Breaking:** `POST /v1/evaluate` needs an API key. It used to answer anyone who could reach it.
  `create_app` now requires `clients`. With no clients configured, everybody is refused.
- Requests over 256 KiB are dropped.

### Fixed
- A later agent in a delegation chain could hide the user's spending cap and add a larger one of
  its own, and `chain.disclosures_pinned` was satisfied. Only the user's mandate counts now.
- `read_presentation` accepted a chain whose last hop delegates further, which is not addressed to
  this merchant. It now fails `chain.verified`.
- Evidence ledger: two writers could take the same sequence number and break the chain.
  Appending is now one locked step, across threads and across processes on one machine.
- Evidence ledger: a write cut short by a crash made every later payment reject. The
  incomplete line is now moved to `<ledger>.torn` and the chain continues.

### Changed
- The demo shop decides with `Ap2Gate`, and the home page's playground uses `/demo/evaluate`, which
  authorises nothing.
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

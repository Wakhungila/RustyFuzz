# Security

Status: CURRENT project policy.

RustyFuzz is a defensive smart-contract testing tool. Authorized vulnerability
research, including bug-bounty and audit-contest work, is permitted only when
the specific target and testing method are explicitly in scope and permitted by
the program's current rules. This repository policy is not itself authorization
to test any third-party system.

For deployed targets:

- Confirm the program is active, the exact contract and chain are in scope, and
  automated fuzzing, local forking, and any required RPC access are allowed.
- Execute generated transactions only in an isolated local fork or another
  program-approved test environment. Never broadcast fuzz-generated transactions
  to a live chain or use real funds.
- Use read-only RPC access, respect provider and program rate limits, and stop if
  testing could degrade service, modify production state, access unauthorized
  accounts or data, or exceed the program's safe-harbor terms.
- Do not test out-of-scope contracts, dependencies, users, or infrastructure.
  If the program disallows automation or local-fork testing, do not run that
  campaign.
- Submit findings only through the program's authorized reporting channel and
  follow its disclosure timeline. Use Satori/LLM-generated material only when
  the program explicitly permits it.

For local development and regression testing, prefer the checked-in fixtures
and controlled test deployments. Production-target testing is never a substitute
for an active authorization and scope review.

Operational guidance:

- Do not commit RPC credentials, API keys, private keys, or `.env` files.
- Do not serialize secrets into run artifacts.
- Sanitize RPC URLs before logging or persisting them.
- Keep external-RPC tests optional and out of mandatory CI.
- Treat generated PoC projects as artifacts until explicitly curated as fixtures.

Report suspected vulnerabilities in RustyFuzz itself through the repository's
normal private disclosure channel once one is configured. Until then, avoid
publishing exploit-ready details in public issue text.

## Dependency vulnerability acceptance

The repository has a formal, fail-closed dependency policy at
`security/vulnerability-policy.json`. The previous `RUSTSEC-2025-0055` exception
was removed by upgrading REVM to `43.0.3`, which moves the Arkworks dependency
path to the patched `tracing-subscriber 0.3.23` line. The current supported EVM
graph has no accepted vulnerability exception.

`scripts/validate_vulnerability_policy.py` validates the policy against both
`cargo audit --json` output and `cargo metadata`. It rejects any vulnerability,
the reintroduced vulnerable package/version, a non-EVM build scope, or any
global cargo-audit ignore.

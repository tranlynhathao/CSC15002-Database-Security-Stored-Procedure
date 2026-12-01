# Security policy

This repository is an academic project and a security portfolio piece. It is not a production service, and all data in it is synthetic.

## Reporting a vulnerability

Report vulnerabilities privately through [GitHub private vulnerability reporting](https://github.com/tranlynhathao/CSC15002-Database-Security-Stored-Procedure/security/advisories/new). Do not open a public issue for a security problem.

Please include the affected file or endpoint, the steps to reproduce, and the impact you expect. Reports are acknowledged within seven days.

## Supported version

| Version | Supported |
|---|---|
| `main` / latest release | Yes |
| `coursework-baseline` (original coursework, `9016f28`) | No: kept unchanged as the reviewed baseline; its weaknesses are documented in [SECURITY_REVIEW.md](docs/security/SECURITY_REVIEW.md) |

## Scope

In scope: the application under `src/`, the database scripts under `database/hardened/`, the Compose deployment and the CI configuration.

Out of scope: the deliberately vulnerable baseline under `database/coursework-baseline/` and `security/repro/baseline/`, findings that are already listed in [SECURITY_REVIEW.md](docs/security/SECURITY_REVIEW.md) or under Limitations in the README, and any system you do not own. Test only against a local deployment (`docker compose up`) or your own codespace.

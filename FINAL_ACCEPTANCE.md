# Final acceptance

**Status: LOCAL VERIFIED.** Every check below was run on 2026-12-13 against the local lab on one machine (macOS, Apple Silicon, Docker via OrbStack), and all automated checks were repeated in GitHub Actions on the same day. Nothing is hosted. All money, users and accounts are synthetic.

Raw outputs of the final run, on commit `86dbef8` (tree `6293a0a`), are in [docs/verification/](docs/verification/).

## Results

| Check | Command | Result | Output |
|---|---|---|---|
| JUnit + Testcontainers (PostgreSQL 18-alpine) | `make test` | 38 tests, 0 failures (7 classes); ledger invariants checked after each | [junit.txt](docs/verification/junit.txt) |
| Black-box API tests against a freshly reset lab | `make api-test` | 39 passed | [api-tests.txt](docs/verification/api-tests.txt) |
| Mutation check: 13 controls removed one at a time | `make mutation` | 13/13 killed (each removal makes a test fail) | [mutation.txt](docs/verification/mutation.txt) |
| Attack walkthrough against the lab | `make demo-attacks` | as listed in the output | [attack-demo.txt](docs/verification/attack-demo.txt) |
| Ledger reconciliation after the tests and the demo | `make reconcile` | 4/4 balances equal their ledger sums; 9 executed transfers, each with two entries, 0 unbalanced | [reconcile.txt](docs/verification/reconcile.txt) |
| Semgrep, gitleaks, Trivy (dependencies and image) | `make scan` | Semgrep 0 findings, gitleaks no leaks, Trivy 0 HIGH/CRITICAL in `pom.xml`, the image OS packages and the jar | [scans.txt](docs/verification/scans.txt) |
| The same checks in GitHub Actions (ubuntu-24.04), commit `6f015bd`, same application code as `86dbef8` | push to `main` | all 4 jobs passed: JUnit 38 tests, 0 failures; API tests 39 passed; demo and reconciliation 4/4 ok, 0 unbalanced; mutation 13/13 killed; gitleaks over 5 commits no leaks, Semgrep 0 findings, Trivy 0 HIGH/CRITICAL in `pom.xml` and the image | [run 49127975758](https://github.com/tranlynhathao/payproof/actions/runs/49127975758) |
| Web client in a headless browser (Chromium via Playwright) | manual | login, key registration, create, request approval, approve, revoke with a wrong password, logout and login as another user all behaved as described in the assessment (F-04, F-11) | not recorded as a file |

## Deliverables

| Item | Where |
|---|---|
| Application: API, web client, database migrations and roles | `backend/`, `db/init/` |
| Reproducible local deployment | `compose.yaml`, `Makefile`, `scripts/init-secrets.sh` |
| Automated tests | `backend/src/test/`, `tests/api/`, `scripts/mutation_check.py` |
| Security architecture, invariants and threat model | [docs/SECURITY_DESIGN.md](docs/SECURITY_DESIGN.md) |
| Security assessment, fixes and retest | [docs/SECURITY_ASSESSMENT.md](docs/SECURITY_ASSESSMENT.md) |
| API reference for authorized test tooling | [docs/API.md](docs/API.md) |
| Demo instructions | [docs/DEMO.md](docs/DEMO.md) |

## Acceptance scenarios

| Scenario | Evidence |
|---|---|
| Cross-account access (BOLA) | `ObjectAuthorizationTest`, `test_access_control.py`, M1 |
| Extra fields and server-owned state | `clientCannotSetServerOwnedFields`, `test_server_owned_fields_cannot_be_sent`, `test_duplicate_fields_are_refused` |
| Change after approval | `changingTheTransferVoidsTheOutstandingApproval`, `test_changing_the_transfer_voids_the_earlier_signature` |
| Challenge reuse | `challengeOfOneTransferCannotApproveAnother`, `aNewChallengeSupersedesTheOldOne`, M3 |
| Replay | `test_replaying_an_approval_under_a_new_key_moves_no_money` |
| Retry | `retryWithTheSameKeyReplaysTheStoredResult`, `test_retry_with_the_same_key_returns_the_first_result` |
| Same key, different payload | `sameKeyWithADifferentBodyIsRefused`, M5 |
| Concurrency | `parallelApprovalsOfOneTransferExecuteOnce`, `parallelApprovalsCannotOverdraw`, `transfersInOppositeDirectionsDoNotDeadlock`, `ApprovalTimingTest`, M4, M10, M11 |
| Expired or revoked key and challenge | `anotherUsersKeyOrARevokedKeyCannotApprove`, `expiredChallengeAndExpiredTransferAreRefused`, M7 |
| UI tampering | The server ignores client state: unknown fields refused, the signed text rebuilt from the database (`signatureMustCoverTheServersTextExactly`) |

## Not done

- No hosting, TLS or edge rate limiting: local lab only, by design (zero infrastructure cost).
- No Android client, device attestation, Frida or MobSF work; the approval protocol was chosen so a later Android Keystore client can use it unchanged.
- No automated browser tests; the web client was checked by hand in a headless browser.
- No dynamic scanner (OWASP ZAP) run.
- The security reviews were sessions run by an AI model, not by a person. No human penetration test.
- Residual risks are listed in [docs/SECURITY_ASSESSMENT.md](docs/SECURITY_ASSESSMENT.md) (F-08, F-09, F-12, F-13) and [docs/SECURITY_DESIGN.md](docs/SECURITY_DESIGN.md) (known limitations).

# Security assessment

Assessment of PayProof itself, on the local lab. It lists what was found, how each finding was fixed or why it was accepted, and how the fix was retested. Everything here was run against an owned, isolated lab on one machine.

F-01 to F-03 were found by a scan, a manual probe and a test during development and fixed before the first commit, `3658cb8`. F-04 to F-14 come from the review of `3658cb8` and are handled in the commit after it. F-15 and F-16 come from a control run against the running lab on 2026-12-24, eleven days after the release. F-17 comes from writing detection rules for the audit events on 2026-12-25.

## Scope and method

| Item | Detail |
|---|---|
| Target | API, web client, database roles and container image |
| Automated tests | JUnit + Testcontainers (PostgreSQL 18), black-box pytest suite against the running lab, mutation check |
| Manual probes | curl against the lab: duplicate JSON keys, oversized and control-character input, `TRACE`, cross-origin preflight, actuator endpoints, long passwords |
| Static and dependency scans | Semgrep 1.172.0 (`p/java`, `p/javascript`, `p/secrets`, `p/sql-injection`), gitleaks, Trivy 0.76.2 (image and `pom.xml`) |
| External control run | BlueForge profile for this Compose project (8 controls: published ports, network egress, container hardening, drift, HTTP headers, image CVEs, secrets), run on 2026-12-24 against the running lab |
| Independent review | One focused code review session run by an AI model (OpenAI Codex CLI, read-only sandbox), not by a person, on commit `3658cb8`; one narrow re-review of the fixes |

Severity: **high**, the approval guarantee can be broken; **medium**, a security property fails under a realistic precondition (a stolen token, leaked database credentials, a race); **low**, limited impact or hard preconditions; **info**, no security impact on its own. Where the review's rating and the final rating differ, both are given.

## Summary

| Id | Finding | Source | Severity | Status |
|---|---|---|---|---|
| F-01 | Base image ships Alpine packages with known HIGH CVEs | Trivy | medium | Fixed |
| F-02 | Duplicate JSON keys accepted, last value wins | Manual probe | low | Fixed |
| F-03 | Web client re-signs on retry, so a retry is refused | API test | low | Fixed |
| F-04 | Approve button can sign a challenge that replaced the one on screen | Review (PP-01) | high → medium | Fixed |
| F-05 | Key revocation can finish while an approval that already checked the key is still running | Review (PP-02) | medium | Fixed |
| F-06 | An approval that waits for a lock can execute after its deadline | Review (PP-03) | medium → low | Fixed |
| F-07 | A stolen token can revoke all of the owner's approval keys | Review (PP-04) | medium → low | Fixed |
| F-08 | Runtime database role can replace password hashes and approval keys | Review (PP-05) | medium | Partly fixed |
| F-09 | One user can create unlimited pending transfers | Review (PP-06) | medium | Fixed |
| F-10 | One wrong password after a lockout expires locks the account again | Review (PP-07) | low | Fixed |
| F-11 | Logout leaves state behind or reports success without server confirmation | Review (PP-09) and re-review | low; re-review additions medium | Fixed |
| F-12 | Refusals that change nothing do not bind the idempotency key | Review (PP-08) | low | Accepted |
| F-13 | Cancel and challenge ignore a request body | Review (PP-10) | info | Accepted |
| F-14 | Suspected deadlock between creating and approving transfers | Review (suspected) | not confirmed | Hardened |
| F-15 | Database container ran as root with default capabilities and no limits | BlueForge control run | medium | Fixed |
| F-16 | Both images had HIGH or CRITICAL CVEs with published fixes eleven days after the release scan | BlueForge control run (Trivy) | medium | Fixed |
| F-17 | Audit events did not record where a request came from, and a rejected token left no trace | Detection rules written for the audit events | low | Fixed |

No finding allowed an ordinary user to move another user's money or to execute a transfer twice through the API. The review reported the same for invariants I1-I4.

## Findings

### F-01 Base image packages with known HIGH CVEs (medium, fixed)

`eclipse-temurin:21-jre-alpine` as pulled on 2026-12-13 contained 12 HIGH entries (6 distinct CVEs) in 7 packages: busybox, busybox-binsh, ssl_client, openssl, libcrypto3, libssl3, sqlite-libs, all with fixed versions available in Alpine. The Java dependencies had none.

- Fix: `apk upgrade --no-cache` in the runtime stage of `backend/Dockerfile`.
- Retest: `trivy image --severity HIGH,CRITICAL payproof-app:local` reports 0; a second scan for LOW and MEDIUM also reports 0.
- Residual: the fix holds only for the day the image is built. Base images are not pinned by digest; a rebuild and a rescan (`make scan`) are needed before each use.

### F-02 Duplicate JSON keys accepted (low, fixed)

`{"amount": 1, "amount": 4000000}` created a transfer of 4,000,000: Jackson keeps the last value. The application itself is consistent, but any other component that reads the first value (a gateway, a log pipeline, a future signing client) would see a different amount than the one stored.

- Reproduce (before the fix): `POST /api/transfers` with the body above returned a pending transfer with `"amount":4000000`.
- Fix: `spring.jackson.read.strict-duplicate-detection: true`.
- Retest: the same request returns `400 malformed_request` and creates nothing (`test_duplicate_fields_are_refused`).

### F-03 Web client re-signs on retry (low, fixed)

ECDSA signatures are randomized. After a network error the client signed the challenge again and resent it under the same `Idempotency-Key`; the body differed, so the server answered `422 idempotency_key_reused`. The server behaved as specified and no money moved twice, but a legitimate retry failed. Found when the first version of `test_retry_with_the_same_key_returns_the_first_result` failed.

- Fix: the client signs once per challenge and resends the stored signature.
- Retest: the pytest case sends the same signature and gets the stored `200`; a re-signed body under the same key gets `422`.

### F-04 Approve can sign a challenge that replaced the one on screen (review: high; final: medium; fixed)

The approve handler read `state.challenge` after awaiting the key from IndexedDB. Asking for a new challenge left the old approval card and button visible. If the transfer had been changed (for example with a stolen token) and the user pressed Approve while a new challenge was loading, the handler could sign the new text, with the new recipient and amount, after the user had looked at the old one. The server would accept it, because the signature is valid for the current version. Rated medium rather than high: it needs a stolen token and a click inside one request round trip.

- Fix (`app.js`): requesting a challenge hides the approval card and clears the challenge at once; the approve handler captures the challenge, transfer id and idempotency key before anything asynchronous runs and stops if the challenge changed.
- Retest: in a headless browser, with an approval card on screen, clicking "Request approval" hides the card in the same event, before the response arrives; the end-to-end flow (register key, create, request approval, approve) still executes the transfer. There is no automated browser test.

### F-05 Revocation can finish during an approval in progress (medium, fixed)

Approval read the key's `revoked_at` without a lock. A validly signed request could pass that check, wait for an account lock held by another transfer, and debit after `POST .../revoke` had already returned. The owner believes the key is revoked while a payment with it is still in flight.

- Fix: the approval reads the key row `FOR SHARE` and holds it until commit. A revocation needs a row lock that conflicts with it, so it either commits before the approval reads the key (the approval then sees it revoked) or waits until the approval commits. The revocation takes that lock before it reads the time, so the recorded `revoked_at` is never earlier than a payment the key approved (from the re-review).
- Retest: `ApprovalTimingTest.revocationWaitsForAnApprovalThatAlreadyCheckedTheKey` holds the payee account lock, starts an approval, then a revocation, and requires that the revocation is blocked until the approval finishes. Mutation M10 removes `FOR SHARE` and the test fails.

### F-06 Approval executes after its deadline when it waited for a lock (review: medium; final: low; fixed)

The time was read once, before the transfer lock, and used for both expiry checks and for `executed_at`. A request that arrived just before the challenge expired could wait for locks and execute after expiry, recording the earlier time. The window is bounded by `lock_timeout` (5 seconds per wait), hence low.

- Fix: the time is read after the transfer lock, and read again after the account locks; both deadlines are checked at that moment, which is also what `executed_at` and the ledger record.
- Retest: `ApprovalTimingTest.anApprovalThatWaitsPastTheChallengeExpiryIsRefused` gives a challenge a 1-2 second life, holds the payee account until it has passed, and expects `422 challenge_expired` with no money moved. Mutation M11 removes the second check and the test fails.

### F-07 A stolen token can revoke all approval keys (review: medium; final: low; fixed)

Listing and revoking keys needed only the bearer token. A thief could remove every key; no money moves, and the owner recovers by registering a key with the password, so the impact is a denial of approvals.

- Fix: `DELETE /api/devices/{id}` became `POST /api/devices/{id}/revoke` with `{password}`, checked like registration (a wrong password counts towards the lockout).
- Retest: wrong password gives `403 reauthentication_failed` and the key still approves; the right password revokes (`ApprovalTest`, `test_revoked_key_cannot_approve`). Mutation M13 removes the check and the tests fail.

### F-08 Runtime database role can replace password hashes and approval keys (medium, partly fixed)

`payproof_app` had table-wide `UPDATE` on `users` and `devices`, so leaked application credentials could replace a password hash or an approval public key and then act as that user through the API. It can also change balances without a ledger entry.

- Fix: migration `V3` limits `UPDATE` to `users(failed_logins, locked_until)` and `devices(revoked_at)`, the only columns the application changes.
- Retest: `DatabasePrivilegesTest` now also expects `UPDATE users SET password_hash ...` and `UPDATE devices SET public_key ...` to fail with SQLState `42501`.
- Residual, accepted: the role must still update balances and append ledger rows. With its credentials an attacker could change a balance directly, and could add matching ledger rows so that `make reconcile` still passes. Moving every posting into one database function owned by a separate role would close this; it is not done in this release.

### F-09 Unlimited pending transfers (medium, fixed)

Any user, even with a zero balance, could create pending transfers without limit; each stores a transfer, an audit event and an idempotency record, and expiry deletes nothing.

- Fix: at most 20 pending, unexpired transfers per user. The count runs under a lock on the user row, so parallel requests cannot overshoot it; the time used for "unexpired" is read after that lock, and a partial index (`V4`) keeps the count cheap however long the user's history is (both from the re-review).
- Retest: `TransferLimitsTest` sends 30 creates in parallel and gets exactly 20 `201` and 10 `409 too_many_pending_transfers`; cancelling one frees a place. Mutation M12 removes the check and the test fails.
- Residual: there is no request-rate limit; refused requests are still audited. In a deployment this belongs to a rate limiter in front of the API.

### F-10 Lockout renewed by one failure after it expires (low, fixed)

The failure counter stayed at 5 after a lock expired, so a single wrong password locked the account for another 15 minutes. An attacker could keep a victim locked out with one request every 15 minutes instead of five.

- Fix: a failure after an expired lock starts a new count at 1 and clears the lock.
- Retest: `AuthenticationTest.oneWrongPasswordAfterTheLockExpiresStartsANewCount`.

### F-11 Logout cleanup in the web client (low, fixed)

A network error during logout skipped local cleanup; a server error was shown as a successful logout; the previous user's accounts and statement stayed in the page and could flash for the next user.

- Fix: local state, every rendered list and every form (including the revocation password field) are cleared in all cases; an unconfirmed server logout is reported; the app view is shown only after the new user's data has loaded, and a token whose account cannot be loaded is discarded. Responses that arrive after a sign-out or another sign-in are dropped instead of drawn (the last three from the re-review).
- Retest: in a headless browser, after typing into the revocation password field and logging out, the session token, the field, the accounts, transfers, statement and device lists are all empty; logging in as bob then shows only bob's account. No automated browser test.

### F-12 Refusals that change nothing do not bind the idempotency key (low, accepted)

A create refused for a foreign source account rolls back, including the idempotency reservation. If the client then reuses that key for a different, valid request, that request runs, and retrying the first one returns `idempotency_key_reused` instead of the original refusal. Accepted: no state changed, the client got a definite answer, and reusing a key for a different request is a client error. Documented in `docs/API.md`.

### F-13 Cancel and challenge ignore a request body (info, accepted)

These endpoints take no body, so a body (for example with `version`) is ignored rather than rejected. No state is taken from it; cancel always applies to the owner's current transfer. Accepted.

### F-14 Suspected create/approve deadlock (not reproduced, hardened)

The review suspected that creating a transfer (whose foreign-key checks take `FOR KEY SHARE` on both accounts) could deadlock with an approval holding `FOR UPDATE` on them. Not reproduced. Because neither path changes key columns, account rows are now locked `FOR NO KEY UPDATE`, which does not conflict with foreign-key checks; user rows during login and re-authentication likewise. The same change stopped a re-authentication from waiting behind every in-flight request of that user. Existing concurrency tests and mutation M4 cover the balance lock.

### F-15 Database container ran with default privileges (medium, fixed)

The `app` service was hardened from the start; the `db` service was not. A control run from outside the project on 2026-12-24 inspected both running containers and failed six items for `db`: it started as root, kept the default capabilities, could gain new privileges, had a writable root filesystem and had no memory or process limit. PostgreSQL itself runs as `postgres`, so this is not a direct way in; it decides how much a process that takes over the container can do afterwards.

- Fix: `db` now starts as `postgres`, with a read-only root filesystem, `tmpfs` for `/tmp` and the socket directory, all capabilities dropped, `no-new-privileges`, a memory limit and a process limit (`compose.yaml`).
- Retest: the same control passes all 28 observations for both containers; the 39 black-box tests pass against the rebuilt lab.
- Lesson: the release checks looked at the application image only. The container that holds the data needs the same checks.

### F-16 Images with fixable HIGH and CRITICAL CVEs after the release scan (medium, fixed)

On 2026-12-13 the application image scanned clean. On 2026-12-24 Trivy reported one CRITICAL entry in it (`tomcat-embed-core`, fixed in 11.0.29), which also means `make scan` and the CI scan job no longer passed. The `postgres:18-alpine` image, which the release never scanned, had 35 fixable HIGH or CRITICAL entries (33 distinct CVEs): 30 in the Go standard library inside `gosu`, the rest in busybox, ssl_client and krb5-libs.

- Fix: Spring Boot 4.2.0 to 4.2.1 for the application; `db/Dockerfile` builds `payproof-db:local` from the PostgreSQL image with `apk upgrade --no-cache` and without `gosu`, which is only needed to step down from root.
- Retest: Trivy reports 0 HIGH or CRITICAL for both images and for `backend/pom.xml`; 38 JUnit tests and 39 black-box tests pass. `make scan` and CI now scan the database image too.
- Residual: as in F-01, a clean scan is true for the day of the build. The CI workflow now also runs every Monday, so a new CVE fails a run within a week; that schedule starts only once the workflow is on the default branch, and GitHub pauses schedules in a repository with no activity for 60 days.

### F-17 Audit events without a source, rejected tokens without a trace (low, fixed)

The audit trail recorded who did what, but not from where. One password tried on many usernames leaves one failure per account, below the five-failure lock, and a failure for a username that does not exist has no account at all, so nothing tied those events together. A request with a token that was unknown, expired or revoked was answered `401` and written nowhere, so token guessing and the late use of a stolen token were invisible.

- Fix: `RequestIdFilter` records the peer address of each request; every audit event carries it in the new `source` column (migration `V5`) and in the log line. `BearerTokenFilter` reports a rejected token as a `TOKEN / DENIED / invalid_token` event in the log.
- Retest: `AuthenticationTest` checks that failures for unknown usernames are stored with their source and that a rejected token is logged without the token value and without an audit row; 40 JUnit tests and 39 black-box tests pass. Against the running lab, one guessed password sent to sixteen usernames raised a per-source alert after the eighth failure, and twelve unissued tokens raised one after the tenth.
- Residual: the source is the TCP peer. In this lab every client on the host appears as the Docker gateway address, and behind a reverse proxy it would be the proxy until a forwarded header is trusted from that proxy only. A rejected token is logged but not stored: anyone can send one, and a row per request would let an anonymous client fill the audit table. A caller that changes its address between requests is not grouped.

## Re-review

A narrow re-review of the fixes (also an AI-model session, not a person) confirmed F-05, F-06 (for the challenge deadline), F-07, F-08 (for the two columns), F-09 (for the cap) and F-10, judged F-04 fixed for the reported race, and confirmed that `FOR NO KEY UPDATE` keeps the balance check race-free. It called F-09 and F-11 partial and reported six new problems, all handled before the final run:

| Re-review item | Handled in |
|---|---|
| Revocation password left in its field after logout (medium) | F-11 |
| A saved session still loading could draw its data into the next user's page (medium) | F-11 |
| A token kept after its account failed to load (medium) | F-11 |
| Pending-transfer count used a time read before the lock wait (low) | F-09 |
| Pending-transfer count scanned the user's whole history under the lock (low) | F-09 |
| `revoked_at` could be earlier than an approval it waited for (low) | F-05 |

Not changed: repeated create-and-cancel still grows the history (a rate limit belongs in front of the API, F-09), and no test crosses the transfer deadline (as opposed to the challenge deadline) while waiting; both use the same code path.

## Checks with no finding

- Semgrep (`p/java`, `p/javascript`, `p/secrets`, `p/sql-injection`) on `backend/src`: 0 findings over 30 files.
- gitleaks over the working tree: no leaks. The lab passwords in `.secrets/` are random, generated locally and git-ignored.
- Trivy on the Java dependencies (`payproof.jar` in the image): 0 HIGH or CRITICAL.
- `TRACE` returns `405`; a cross-origin preflight gets no `Access-Control-Allow-Origin`; `/actuator/env` and other actuator endpoints except health are refused; a 100-character password gets the normal `401`; memo with control characters or over 140 characters is refused.

## Not covered

- No dynamic scanner (for example OWASP ZAP) was run; the security headers are checked by `test_browser_protections.py`.
- No browser automation test suite; the client fixes F-04 and F-11 were checked by hand in a headless browser.
- The review sessions were run by an AI model. No human penetration test was done.

# API reference

Base URL of the local lab: `http://127.0.0.1:8080`. JSON in and out. All `/api` endpoints except login need `Authorization: Bearer <token>`.

This lab is an authorized test target only when you run it yourself on your own machine. The endpoints below, the lab users and `make reset` are what an external assessment tool needs.

## Endpoints

| Method and path | Body | Success | Notes |
|---|---|---|---|
| `POST /api/auth/login` | `{username, password}` | `200 {token, expiresAt, user}` | Token valid 30 minutes |
| `POST /api/auth/logout` | none | `204` | Revokes the token |
| `GET /api/me` | | `200 {username, displayName, accounts[]}` | |
| `GET /api/accounts/{number}/entries` | | `200 [ledger entries]` | Own accounts only |
| `POST /api/transfers` | `{fromAccount, toAccount, amount, memo?}` | `201 transfer` | `Idempotency-Key` required; at most 20 pending transfers per user |
| `GET /api/transfers` | | `200 [transfer]` | Own transfers, newest 50 |
| `GET /api/transfers/{id}` | | `200 transfer` | |
| `PATCH /api/transfers/{id}` | `{toAccount?, amount?, memo?}` | `200 transfer` | Pending only; version + 1, closes open challenges |
| `POST /api/transfers/{id}/challenge` | none | `201 {challengeId, transferId, payload, expiresAt}` | Text to sign; closes earlier challenges |
| `POST /api/transfers/{id}/approve` | `{challengeId, deviceId, signature}` | `200 transfer` | `Idempotency-Key` required; signature: base64 of the 64-byte P1363 ECDSA P-256/SHA-256 signature of `payload` (UTF-8) |
| `POST /api/transfers/{id}/cancel` | none | `200 transfer` | Pending only |
| `GET /api/devices` | | `200 [device]` | |
| `POST /api/devices` | `{label, publicKey, password}` | `201 device` | `publicKey`: base64 SubjectPublicKeyInfo (DER) of a P-256 key |
| `POST /api/devices/{id}/revoke` | `{password}` | `204` | Revoke a key; needs the password |
| `GET /actuator/health` | | `200 {"status":"UP"}` | No authentication |

`amount` is a whole number of VND between 1 and 50,000,000. Account numbers look like `9704-0001`.

## Idempotency

`Idempotency-Key`: 8-64 characters from `[A-Za-z0-9_-]`, scoped to the user. Same key and same body: the stored response comes back with `Idempotent-Replayed: true` and nothing runs again. Same key with a different body or endpoint: `422 idempotency_key_reused`. Refusals that change nothing (validation, not found) are not stored.

## Errors

Every error is `{"error": "<code>", "message": "<text>"}`; approval refusals also include the transfer as `transfer`.

| Status | Codes |
|---|---|
| 400 | `malformed_request` (bad JSON, unknown or mistyped field), `validation_failed`, `idempotency_key_required`, `nothing_to_update` |
| 401 | `unauthenticated`, `invalid_credentials` |
| 403 | `reauthentication_failed`, `device_revoked`, `forbidden` |
| 404 | `transfer_not_found`, `account_not_found`, `device_not_found`, `not_found` |
| 409 | `transfer_not_pending`, `transfer_expired`, `transfer_changed`, `challenge_closed`, `challenge_already_used`, `too_many_devices`, `too_many_pending_transfers` |
| 422 | `source_account_invalid`, `destination_account_invalid`, `same_account`, `amount_invalid`, `amount_over_limit`, `challenge_invalid`, `challenge_expired`, `device_invalid`, `signature_invalid`, `public_key_invalid`, `insufficient_funds`, `idempotency_key_reused` |

Every response carries `X-Request-Id`, which is also in the server's audit log.

## Lab users

Created on an empty database by `make up`. Passwords are random, in `.secrets/password_<user>`.

| User | Account | Opening balance (VND) | Role in tests |
|---|---|---|---|
| alice | 9704-0001 | 5,000,000 | Main payer |
| bob | 9704-0002 | 1,000,000 | Payee |
| mallory | 9704-0003 | 1,000,000 | Attacker with a valid account |
| carol | 9704-0004 | 100,000 | Overdraft race test |

`make reset` wipes the database and recreates them.

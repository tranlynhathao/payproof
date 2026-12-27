#!/usr/bin/env python3
"""Do the security tests notice when a control is removed?

For each mutation below, a copy of backend/ gets one control deleted, then the
related JUnit tests run against it. A mutation is KILLED when those tests
fail, which is the expected result; SURVIVED means the tests did not notice.
The same tests first run against an unchanged copy and must pass: if they
cannot (no Docker for Testcontainers, a broken build), every mutation would
look killed for the wrong reason, so the check stops there.
The source tree is never modified.

Usage: python3 scripts/mutation_check.py [mutation-id ...]
Needs Docker (Testcontainers) and Maven with the dependencies already cached.
"""

from __future__ import annotations

import shutil
import subprocess
import sys
import tempfile
import time
from pathlib import Path

ROOT = Path(__file__).resolve().parent.parent
SRC = "src/main/java/dev/payproof"

MUTATIONS = [
    ("M1", "transfer queries ignore the owner",
     f"{SRC}/transfer/TransferService.java",
     '" WHERE t.id = :id AND t.owner_id = :owner"', '" WHERE t.id = :id AND :owner = :owner"',
     "ObjectAuthorizationTest"),
    ("M2", "approval signature is not checked",
     f"{SRC}/transfer/TransferService.java",
     "if (!ApprovalKeys.verify(publicKey, payload, decodeSignature(request.signature()))) {", "if (false) {",
     "ApprovalTest"),
    ("M3", "closed challenges are accepted",
     f"{SRC}/transfer/TransferService.java",
     "if (challenge.closeReason() != null) {", "if (false) {",
     "ApprovalTest"),
    ("M4", "accounts are not locked before the balance check",
     f"{SRC}/transfer/TransferService.java",
     "ORDER BY id FOR NO KEY UPDATE", "ORDER BY id",
     "IdempotencyAndConcurrencyTest"),
    ("M5", "idempotency key reuse with another body is accepted",
     f"{SRC}/common/IdempotencyService.java",
     "if (!previous.operation().equals(operation) || !MessageDigest.isEqual(previous.hash(), requestHash)) {",
     "if (false) {",
     "IdempotencyAndConcurrencyTest"),
    ("M6", "approval device is not checked against the caller",
     f"{SRC}/transfer/TransferService.java",
     "WHERE id = :id AND user_id = :user", "WHERE id = :id AND :user = :user",
     "ApprovalTest"),
    ("M7", "revoked devices can still approve",
     f"{SRC}/transfer/TransferService.java",
     "if (device.get().revoked()) {", "if (false) {",
     "ApprovalTest"),
    ("M8", "registering a key does not ask for the password",
     f"{SRC}/security/DeviceService.java",
     'auth.reauthenticate(user.id(), password, "DEVICE_REGISTER");', "",
     "ApprovalTest"),
    ("M9", "account lockout is not enforced",
     f"{SRC}/security/AuthService.java",
     "if (locked) {", "if (false) {",
     "AuthenticationTest"),
    ("M10", "approval does not lock the key row against revocation",
     f"{SRC}/transfer/TransferService.java",
     "WHERE id = :id AND user_id = :user FOR SHARE", "WHERE id = :id AND user_id = :user",
     "ApprovalTimingTest"),
    ("M11", "challenge expiry is not checked again after waiting",
     f"{SRC}/transfer/TransferService.java",
     "\n\t\tif (!now.isBefore(challenge.expiresAt())) {", "\n\t\tif (false) {",
     "ApprovalTimingTest"),
    ("M12", "pending transfer limit is not enforced",
     f"{SRC}/transfer/TransferService.java",
     "if (pending >= props.maxPendingTransfers()) {", "if (false) {",
     "TransferLimitsTest"),
    ("M13", "revoking a key does not ask for the password",
     f"{SRC}/security/DeviceService.java",
     'auth.reauthenticate(user.id(), password, "DEVICE_REVOKE");', "",
     "ApprovalTest"),
]


def test(work: Path, tests: str) -> subprocess.CompletedProcess:
    return subprocess.run(["mvn", "-q", "-o", "-B", "test", f"-Dtest={tests}", "-Dsurefire.failIfNoSpecifiedTests=false"],
                          cwd=work, capture_output=True, text=True)


def copy(tmp: str) -> Path:
    work = Path(tmp) / "backend"
    shutil.copytree(ROOT / "backend", work, ignore=shutil.ignore_patterns("target"))
    shutil.copytree(ROOT / "db", Path(tmp) / "db")
    return work


def baseline(selected) -> str | None:
    """The tests the mutations rely on, on unchanged code. None when they pass."""
    tests = ",".join(sorted({m[5] for m in selected}))
    with tempfile.TemporaryDirectory(prefix="payproof-baseline-") as tmp:
        result = test(copy(tmp), tests)
    if result.returncode == 0:
        return None
    return "\n".join((result.stdout + result.stderr).splitlines()[-25:])


def run(mutation) -> tuple[str, float]:
    mid, _, rel, old, new, tests = mutation
    with tempfile.TemporaryDirectory(prefix=f"payproof-{mid}-") as tmp:
        target = copy(tmp) / rel
        text = target.read_text()
        if text.count(old) != 1:
            return f"NOT APPLIED (pattern found {text.count(old)} times)", 0.0
        target.write_text(text.replace(old, new))
        start = time.monotonic()
        result = test(Path(tmp) / "backend", tests)
        elapsed = time.monotonic() - start
        if result.returncode == 0:
            return "SURVIVED (tests still pass)", elapsed
        if "Tests run:" not in result.stdout and "Tests run:" not in result.stderr:
            return "BUILD ERROR (not a test result)", elapsed
        return "KILLED (tests fail)", elapsed


def main() -> int:
    wanted = set(sys.argv[1:])
    selected = [m for m in MUTATIONS if not wanted or m[0] in wanted]
    failure = baseline(selected)
    if failure is not None:
        print("The tests fail on unchanged code, so no mutation result would mean anything:\n")
        print(failure)
        return 2
    print("baseline: the tests pass on unchanged code\n")
    survived = 0
    print(f"{'id':<4} {'removed control':<55} {'tests':<30} result")
    for m in selected:
        outcome, seconds = run(m)
        if not outcome.startswith("KILLED"):
            survived += 1
        print(f"{m[0]:<4} {m[1]:<55} {m[5]:<30} {outcome} [{seconds:.0f}s]", flush=True)
    print(f"\n{len(selected) - survived}/{len(selected)} mutations killed")
    return 1 if survived else 0


if __name__ == "__main__":
    sys.exit(main())

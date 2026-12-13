-- The application changes only these columns of users and devices. With
-- table-wide UPDATE, a leaked application credential could replace a password
-- hash or an approval public key (SECURITY_ASSESSMENT.md, F-08).
REVOKE UPDATE ON users, devices FROM payproof_app;
GRANT UPDATE (failed_logins, locked_until) ON users TO payproof_app;
GRANT UPDATE (revoked_at) ON devices TO payproof_app;

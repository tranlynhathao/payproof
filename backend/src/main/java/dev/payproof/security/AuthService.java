package dev.payproof.security;

import java.time.Clock;
import java.time.Instant;
import java.time.OffsetDateTime;
import java.time.ZoneOffset;
import java.util.Base64;
import java.util.Optional;

import dev.payproof.common.ApiException;
import dev.payproof.common.AuditService;
import dev.payproof.common.Crypto;
import dev.payproof.common.PayproofProperties;

import org.springframework.http.HttpStatus;
import org.springframework.jdbc.core.simple.JdbcClient;
import org.springframework.security.crypto.password.PasswordEncoder;
import org.springframework.stereotype.Service;
import org.springframework.transaction.annotation.Transactional;

/**
 * Password login, opaque bearer tokens and password re-authentication.
 *
 * - Tokens are 32 random bytes; only their SHA-256 is stored, so a database
 *   read does not give usable tokens.
 * - Five wrong passwords lock the account for 15 minutes. While locked, even
 *   the right password gets the same answer as a wrong one.
 * - An unknown username costs the same password-hash work as a known one.
 */
@Service
public class AuthService {

	static final int MAX_FAILED_LOGINS = 5;

	static final java.time.Duration LOCK_DURATION = java.time.Duration.ofMinutes(15);

	private final JdbcClient jdbc;

	private final PasswordEncoder encoder;

	private final AuditService audit;

	private final PayproofProperties props;

	private final Clock clock;

	private final String dummyHash;

	public AuthService(JdbcClient jdbc, PasswordEncoder encoder, AuditService audit, PayproofProperties props,
			Clock clock) {
		this.jdbc = jdbc;
		this.encoder = encoder;
		this.audit = audit;
		this.props = props;
		this.clock = clock;
		this.dummyHash = encoder.encode("payproof-dummy-password");
	}

	public record LoginResult(String token, Instant expiresAt, AuthUser user) {
	}

	private record Credentials(long id, String username, String displayName, String passwordHash,
			OffsetDateTime lockedUntil) {
	}

	/** Commits on refusal too, so the failed-login counter and the audit event are kept. */
	@Transactional(noRollbackFor = ApiException.class)
	public LoginResult login(String username, String password) {
		Optional<Credentials> found = jdbc.sql("""
				SELECT id, username, display_name, password_hash, locked_until
				FROM users WHERE username = :username FOR NO KEY UPDATE""")
			.param("username", username)
			.query((rs, i) -> new Credentials(rs.getLong(1), rs.getString(2), rs.getString(3), rs.getString(4),
					rs.getObject(5, OffsetDateTime.class)))
			.optional();
		if (found.isEmpty()) {
			encoder.matches(password, dummyHash);
			audit.record(null, "LOGIN", "DENIED", "unknown_user", null);
			throw invalidCredentials();
		}
		Credentials user = found.get();
		verifyPassword(user, password, "LOGIN");

		byte[] raw = Crypto.randomBytes(32);
		String token = Crypto.base64Url(raw);
		Instant now = clock.instant();
		Instant expiresAt = now.plus(props.tokenTtl());
		jdbc.sql("""
				INSERT INTO api_tokens (token_hash, user_id, created_at, expires_at)
				VALUES (:hash, :userId, :now, :expiresAt)""")
			.param("hash", Crypto.sha256(raw))
			.param("userId", user.id())
			.param("now", utc(now))
			.param("expiresAt", utc(expiresAt))
			.update();
		audit.record(user.id(), "LOGIN", "SUCCESS", null, null);
		return new LoginResult(token, expiresAt, new AuthUser(user.id(), user.username(), user.displayName()));
	}

	/** Step-up check before sensitive account changes (registering an approval key). */
	@Transactional(noRollbackFor = ApiException.class)
	public void reauthenticate(long userId, String password, String action) {
		Credentials user = jdbc.sql("""
				SELECT id, username, display_name, password_hash, locked_until
				FROM users WHERE id = :id FOR NO KEY UPDATE""")
			.param("id", userId)
			.query((rs, i) -> new Credentials(rs.getLong(1), rs.getString(2), rs.getString(3), rs.getString(4),
					rs.getObject(5, OffsetDateTime.class)))
			.single();
		try {
			verifyPassword(user, password, action);
		}
		catch (ApiException e) {
			throw new ApiException(HttpStatus.FORBIDDEN, "reauthentication_failed", "Password check failed");
		}
	}

	private void verifyPassword(Credentials user, String password, String action) {
		Instant now = clock.instant();
		boolean locked = user.lockedUntil() != null && user.lockedUntil().toInstant().isAfter(now);
		boolean matches = encoder.matches(password, user.passwordHash());
		if (locked) {
			audit.record(user.id(), action, "DENIED", "account_locked", null);
			throw invalidCredentials();
		}
		if (!matches) {
			jdbc.sql("""
					UPDATE users SET
					    failed_logins = CASE WHEN locked_until <= :now THEN 1 ELSE failed_logins + 1 END,
					    locked_until = CASE
					        WHEN locked_until <= :now THEN NULL
					        WHEN failed_logins + 1 >= :max THEN :lockUntil
					        ELSE locked_until END
					WHERE id = :id""")
				.param("now", utc(now))
				.param("max", MAX_FAILED_LOGINS)
				.param("lockUntil", utc(now.plus(LOCK_DURATION)))
				.param("id", user.id())
				.update();
			audit.record(user.id(), action, "DENIED", "wrong_password", null);
			throw invalidCredentials();
		}
		jdbc.sql("UPDATE users SET failed_logins = 0, locked_until = NULL WHERE id = :id")
			.param("id", user.id())
			.update();
	}

	/** Returns the user for a valid, unexpired, unrevoked token. */
	public Optional<AuthUser> authenticate(String token) {
		byte[] raw;
		try {
			raw = Base64.getUrlDecoder().decode(token);
		}
		catch (IllegalArgumentException e) {
			return Optional.empty();
		}
		if (raw.length != 32) {
			return Optional.empty();
		}
		return jdbc.sql("""
				SELECT u.id, u.username, u.display_name
				FROM api_tokens t JOIN users u ON u.id = t.user_id
				WHERE t.token_hash = :hash AND t.revoked_at IS NULL AND t.expires_at > :now""")
			.param("hash", Crypto.sha256(raw))
			.param("now", utc(clock.instant()))
			.query((rs, i) -> new AuthUser(rs.getLong(1), rs.getString(2), rs.getString(3)))
			.optional();
	}

	/** A token was sent and is unknown, expired or revoked: guessing, or a stolen token used late. */
	public void tokenRejected() {
		audit.logOnly("TOKEN", "DENIED", "invalid_token");
	}

	@Transactional
	public void logout(AuthUser user, String token) {
		byte[] raw = Base64.getUrlDecoder().decode(token);
		jdbc.sql("UPDATE api_tokens SET revoked_at = :now WHERE token_hash = :hash AND revoked_at IS NULL")
			.param("now", utc(clock.instant()))
			.param("hash", Crypto.sha256(raw))
			.update();
		audit.record(user.id(), "LOGOUT", "SUCCESS", null, null);
	}

	private static ApiException invalidCredentials() {
		return new ApiException(HttpStatus.UNAUTHORIZED, "invalid_credentials", "Wrong username or password");
	}

	static OffsetDateTime utc(Instant instant) {
		return instant.atOffset(ZoneOffset.UTC);
	}

}

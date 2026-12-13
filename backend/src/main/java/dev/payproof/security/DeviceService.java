package dev.payproof.security;

import java.time.Clock;
import java.time.Instant;
import java.util.Base64;
import java.util.List;
import java.util.UUID;

import dev.payproof.common.ApiException;
import dev.payproof.common.AuditService;
import dev.payproof.common.PayproofProperties;

import org.springframework.http.HttpStatus;
import org.springframework.jdbc.core.simple.JdbcClient;
import org.springframework.stereotype.Service;
import org.springframework.transaction.annotation.Transactional;

/**
 * Registration and revocation of approval keys ("devices").
 *
 * Registering a key needs the account password again: a stolen bearer token
 * alone must not be enough to add a key and then approve transfers with it.
 */
@Service
public class DeviceService {

	private final JdbcClient jdbc;

	private final AuthService auth;

	private final AuditService audit;

	private final PayproofProperties props;

	private final Clock clock;

	public DeviceService(JdbcClient jdbc, AuthService auth, AuditService audit, PayproofProperties props, Clock clock) {
		this.jdbc = jdbc;
		this.auth = auth;
		this.audit = audit;
		this.props = props;
		this.clock = clock;
	}

	public record DeviceView(UUID id, String label, Instant createdAt, Instant revokedAt) {
	}

	@Transactional(noRollbackFor = ApiException.class)
	public DeviceView register(AuthUser user, String label, String publicKeyBase64, String password) {
		auth.reauthenticate(user.id(), password, "DEVICE_REGISTER");

		byte[] der;
		try {
			der = Base64.getDecoder().decode(publicKeyBase64);
		}
		catch (IllegalArgumentException e) {
			der = null;
		}
		if (ApprovalKeys.parse(der).isEmpty()) {
			throw new ApiException(HttpStatus.UNPROCESSABLE_CONTENT, "public_key_invalid",
					"publicKey must be a base64 SubjectPublicKeyInfo of an ECDSA P-256 key");
		}
		long active = jdbc.sql("SELECT count(*) FROM devices WHERE user_id = :userId AND revoked_at IS NULL")
			.param("userId", user.id())
			.query(Long.class)
			.single();
		if (active >= props.maxDevices()) {
			throw new ApiException(HttpStatus.CONFLICT, "too_many_devices",
					"Revoke a device before registering another one");
		}
		UUID id = UUID.randomUUID();
		Instant now = clock.instant();
		jdbc.sql("""
				INSERT INTO devices (id, user_id, label, public_key, created_at)
				VALUES (:id, :userId, :label, :key, :now)""")
			.param("id", id)
			.param("userId", user.id())
			.param("label", label)
			.param("key", der)
			.param("now", AuthService.utc(now))
			.update();
		audit.record(user.id(), "DEVICE_REGISTER", "SUCCESS", null, null);
		return new DeviceView(id, label, now, null);
	}

	public List<DeviceView> list(AuthUser user) {
		return jdbc.sql("""
				SELECT id, label, created_at, revoked_at FROM devices
				WHERE user_id = :userId ORDER BY created_at""")
			.param("userId", user.id())
			.query((rs, i) -> new DeviceView(rs.getObject(1, UUID.class), rs.getString(2),
					rs.getObject(3, java.time.OffsetDateTime.class).toInstant(),
					rs.getObject(4, java.time.OffsetDateTime.class) == null ? null
							: rs.getObject(4, java.time.OffsetDateTime.class).toInstant()))
			.list();
	}

	@Transactional(noRollbackFor = ApiException.class)
	public void revoke(AuthUser user, UUID deviceId, String password) {
		auth.reauthenticate(user.id(), password, "DEVICE_REVOKE");
		// Lock first: an approval that already checked this key holds it until
		// it commits. The revocation time is read after that wait, so it is
		// never earlier than a payment the key approved.
		jdbc.sql("SELECT 1 FROM devices WHERE id = :id AND user_id = :userId FOR NO KEY UPDATE")
			.param("id", deviceId)
			.param("userId", user.id())
			.query(Integer.class)
			.optional();
		int changed = jdbc.sql("""
				UPDATE devices SET revoked_at = :now
				WHERE id = :id AND user_id = :userId AND revoked_at IS NULL""")
			.param("now", AuthService.utc(clock.instant()))
			.param("id", deviceId)
			.param("userId", user.id())
			.update();
		if (changed == 0) {
			throw new ApiException(HttpStatus.NOT_FOUND, "device_not_found", "No active device with this id",
					"DEVICE_REVOKE", "not_found_or_foreign", null);
		}
		audit.record(user.id(), "DEVICE_REVOKE", "SUCCESS", null, null);
	}

}

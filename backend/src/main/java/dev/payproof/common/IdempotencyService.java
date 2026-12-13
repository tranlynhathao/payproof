package dev.payproof.common;

import java.security.MessageDigest;
import java.time.Clock;
import java.time.OffsetDateTime;
import java.time.ZoneOffset;
import java.util.function.Supplier;
import java.util.regex.Pattern;

import tools.jackson.databind.json.JsonMapper;

import org.springframework.http.HttpStatus;
import org.springframework.jdbc.core.simple.JdbcClient;
import org.springframework.stereotype.Service;
import org.springframework.transaction.annotation.Propagation;
import org.springframework.transaction.annotation.Transactional;

/**
 * Database-backed idempotency for operations that move money or create state.
 *
 * Semantics (per user and key):
 * - first request: the operation runs and its response is stored in the same
 *   transaction as its effects, so either both exist or neither does;
 * - same key, same operation and body: the stored response is returned and
 *   nothing runs again (header Idempotent-Replayed: true);
 * - same key with a different operation or body: 422 idempotency_key_reused.
 *
 * Concurrent requests with the same key: the second INSERT waits on the
 * first one's uncommitted row, then sees it committed and replays it.
 */
@Service
public class IdempotencyService {

	private static final Pattern KEY = Pattern.compile("^[A-Za-z0-9_-]{8,64}$");

	private final JdbcClient jdbc;

	private final JsonMapper json;

	private final Clock clock;

	public IdempotencyService(JdbcClient jdbc, JsonMapper json, Clock clock) {
		this.jdbc = jdbc;
		this.json = json;
		this.clock = clock;
	}

	@Transactional(propagation = Propagation.MANDATORY)
	public StoredResponse run(long userId, String key, String operation, Object request,
			Supplier<StoredResponse> action) {
		if (key == null || !KEY.matcher(key).matches()) {
			throw new ApiException(HttpStatus.BAD_REQUEST, "idempotency_key_required",
					"Send an Idempotency-Key header of 8-64 characters [A-Za-z0-9_-]");
		}
		byte[] requestHash = Crypto.sha256(operation + "\n" + json.writeValueAsString(request));

		int inserted = jdbc.sql("""
				INSERT INTO idempotency_records (user_id, idem_key, operation, request_hash, created_at)
				VALUES (:userId, :key, :operation, :hash, :now)
				ON CONFLICT (user_id, idem_key) DO NOTHING""")
			.param("userId", userId)
			.param("key", key)
			.param("operation", operation)
			.param("hash", requestHash)
			.param("now", OffsetDateTime.now(clock).withOffsetSameInstant(ZoneOffset.UTC))
			.update();

		if (inserted == 0) {
			Previous previous = jdbc.sql("""
					SELECT operation, request_hash, response_status, response_body
					FROM idempotency_records WHERE user_id = :userId AND idem_key = :key""")
				.param("userId", userId)
				.param("key", key)
				.query((rs, i) -> new Previous(rs.getString(1), rs.getBytes(2), rs.getInt(3), rs.getString(4)))
				.single();
			if (!previous.operation().equals(operation) || !MessageDigest.isEqual(previous.hash(), requestHash)) {
				throw new ApiException(HttpStatus.UNPROCESSABLE_CONTENT, "idempotency_key_reused",
						"This Idempotency-Key was already used for a different request", "IDEMPOTENCY",
						"key_reused", null);
			}
			return new StoredResponse(previous.status(), previous.body(), true);
		}

		StoredResponse response = action.get();
		jdbc.sql("""
				UPDATE idempotency_records SET response_status = :status, response_body = :body
				WHERE user_id = :userId AND idem_key = :key""")
			.param("status", response.status())
			.param("body", response.body())
			.param("userId", userId)
			.param("key", key)
			.update();
		return response;
	}

	private record Previous(String operation, byte[] hash, int status, String body) {
	}

}

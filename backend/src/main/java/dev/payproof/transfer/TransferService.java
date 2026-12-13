package dev.payproof.transfer;

import java.time.Clock;
import java.time.Instant;
import java.time.OffsetDateTime;
import java.time.ZoneOffset;
import java.time.temporal.ChronoUnit;
import java.util.Base64;
import java.util.List;
import java.util.Optional;
import java.util.UUID;

import dev.payproof.common.ApiException;
import dev.payproof.common.AuditService;
import dev.payproof.common.Crypto;
import dev.payproof.common.ErrorBody;
import dev.payproof.common.IdempotencyService;
import dev.payproof.common.PayproofProperties;
import dev.payproof.common.StoredResponse;
import dev.payproof.security.ApprovalKeys;
import dev.payproof.security.AuthUser;
import dev.payproof.transfer.TransferRow.TransferView;
import jakarta.validation.constraints.NotBlank;
import jakarta.validation.constraints.NotNull;
import jakarta.validation.constraints.Pattern;
import jakarta.validation.constraints.Positive;
import jakarta.validation.constraints.Size;
import tools.jackson.databind.json.JsonMapper;

import org.springframework.http.HttpStatus;
import org.springframework.jdbc.core.simple.JdbcClient;
import org.springframework.stereotype.Service;
import org.springframework.transaction.annotation.Transactional;

/**
 * Transfer lifecycle: PENDING_APPROVAL -> EXECUTED | FAILED | CANCELLED | EXPIRED.
 *
 * Only the server moves a transfer between states. A transfer is executed by
 * one approval: a signature, by one of the owner's active approval keys, over
 * a fresh single-use challenge that names the transfer's current version,
 * recipient and amount (ApprovalPayload).
 *
 * Every query that reads or changes a transfer filters on the caller as owner,
 * so another user's transfer is simply "not found".
 */
@Service
public class TransferService {

	static final int MAX_SIGNATURE_FAILURES = 3;

	private final JdbcClient jdbc;

	private final IdempotencyService idempotency;

	private final AuditService audit;

	private final JsonMapper json;

	private final PayproofProperties props;

	private final Clock clock;

	public TransferService(JdbcClient jdbc, IdempotencyService idempotency, AuditService audit, JsonMapper json,
			PayproofProperties props, Clock clock) {
		this.jdbc = jdbc;
		this.idempotency = idempotency;
		this.audit = audit;
		this.json = json;
		this.props = props;
		this.clock = clock;
	}

	public record CreateTransferRequest(@NotNull @Pattern(regexp = "\\d{4}-\\d{4}") String fromAccount,
			@NotNull @Pattern(regexp = "\\d{4}-\\d{4}") String toAccount, @NotNull @Positive Long amount,
			@Size(max = 140) @Pattern(regexp = "[^\\p{Cntrl}]*") String memo) {
	}

	public record UpdateTransferRequest(@Pattern(regexp = "\\d{4}-\\d{4}") String toAccount, @Positive Long amount,
			@Size(max = 140) @Pattern(regexp = "[^\\p{Cntrl}]*") String memo) {
	}

	public record ApproveRequest(@NotNull UUID challengeId, @NotNull UUID deviceId,
			@NotBlank @Size(max = 200) String signature) {
	}

	public record ChallengeView(UUID challengeId, UUID transferId, String payload, Instant expiresAt) {
	}

	private record ChallengeRow(UUID id, int transferVersion, byte[] nonce, Instant expiresAt, int failedAttempts,
			String closeReason) {
	}

	private record DeviceRow(UUID id, byte[] publicKey, boolean revoked) {
	}

	private record Balance(UUID id, long balance) {
	}

	// ---------------------------------------------------------------- create

	@Transactional
	public StoredResponse create(AuthUser user, String key, CreateTransferRequest request) {
		return idempotency.run(user.id(), key, "POST /api/transfers", request, () -> {
			// Each pending transfer is stored until it expires, so one user cannot
			// keep more than a few open. Locking the user row first makes the count
			// exact under parallel requests; the clock is read after the wait.
			jdbc.sql("SELECT 1 FROM users WHERE id = :id FOR NO KEY UPDATE").param("id", user.id()).query(Integer.class).single();
			Instant now = clock.instant();
			UUID sourceId = jdbc.sql("SELECT id FROM accounts WHERE number = :number AND owner_id = :owner")
				.param("number", request.fromAccount())
				.param("owner", user.id())
				.query(UUID.class)
				.optional()
				.orElseThrow(() -> new ApiException(HttpStatus.UNPROCESSABLE_CONTENT, "source_account_invalid",
						"fromAccount is not one of your accounts", "TRANSFER_CREATE", "source_not_owned", null));
			UUID destinationId = accountId(request.toAccount(), "TRANSFER_CREATE");
			long amount = checkAmount(request.amount());
			if (sourceId.equals(destinationId)) {
				throw new ApiException(HttpStatus.UNPROCESSABLE_CONTENT, "same_account",
						"Source and destination must differ");
			}
			long pending = jdbc.sql("""
					SELECT count(*) FROM transfers
					WHERE owner_id = :owner AND status = 'PENDING_APPROVAL' AND expires_at > :now""")
				.param("owner", user.id())
				.param("now", utc(now))
				.query(Long.class)
				.single();
			if (pending >= props.maxPendingTransfers()) {
				throw new ApiException(HttpStatus.CONFLICT, "too_many_pending_transfers",
						"Approve, cancel or wait for some pending transfers first", "TRANSFER_CREATE",
						"pending_limit", null);
			}
			UUID id = UUID.randomUUID();
			jdbc.sql("""
					INSERT INTO transfers (id, owner_id, source_id, destination_id, amount, currency, memo, status,
					                       version, created_at, updated_at, expires_at)
					VALUES (:id, :owner, :source, :destination, :amount, 'VND', :memo, 'PENDING_APPROVAL',
					        1, :now, :now, :expiresAt)""")
				.param("id", id)
				.param("owner", user.id())
				.param("source", sourceId)
				.param("destination", destinationId)
				.param("amount", amount)
				.param("memo", request.memo() == null ? "" : request.memo())
				.param("now", utc(now))
				.param("expiresAt", utc(now.plus(props.transferTtl())))
				.update();
			audit.record(user.id(), "TRANSFER_CREATE", "SUCCESS", null, id);
			return json(201, load(id).view(now));
		});
	}

	// ------------------------------------------------------------------ read

	public TransferView get(AuthUser user, UUID id) {
		return findOwned(user, id, false, "TRANSFER_READ").view(clock.instant());
	}

	public List<TransferView> list(AuthUser user) {
		Instant now = clock.instant();
		return jdbc.sql(TransferRow.SELECT + " WHERE t.owner_id = :owner ORDER BY t.created_at DESC LIMIT 50")
			.param("owner", user.id())
			.query(TransferRow::map)
			.list()
			.stream()
			.map(t -> t.view(now))
			.toList();
	}

	// ---------------------------------------------------------------- change

	/** Changing a pending transfer bumps its version and voids every open challenge. */
	@Transactional
	public TransferView update(AuthUser user, UUID id, UpdateTransferRequest request) {
		if (request.toAccount() == null && request.amount() == null && request.memo() == null) {
			throw new ApiException(HttpStatus.BAD_REQUEST, "nothing_to_update", "Send toAccount, amount or memo");
		}
		Instant now = clock.instant();
		TransferRow t = findOwned(user, id, true, "TRANSFER_UPDATE");
		requireOpen(t, now, "TRANSFER_UPDATE");
		UUID destinationId = request.toAccount() == null ? t.destinationId()
				: accountId(request.toAccount(), "TRANSFER_UPDATE");
		if (destinationId.equals(t.sourceId())) {
			throw new ApiException(HttpStatus.UNPROCESSABLE_CONTENT, "same_account",
					"Source and destination must differ");
		}
		long amount = request.amount() == null ? t.amount() : checkAmount(request.amount());
		jdbc.sql("""
				UPDATE transfers SET destination_id = :destination, amount = :amount, memo = :memo,
				       version = version + 1, updated_at = :now
				WHERE id = :id""")
			.param("destination", destinationId)
			.param("amount", amount)
			.param("memo", request.memo() == null ? t.memo() : request.memo())
			.param("now", utc(now))
			.param("id", id)
			.update();
		closeOpenChallenges(id, "TRANSFER_CHANGED", now);
		audit.record(user.id(), "TRANSFER_UPDATE", "SUCCESS", null, id);
		return load(id).view(now);
	}

	@Transactional
	public TransferView cancel(AuthUser user, UUID id) {
		Instant now = clock.instant();
		TransferRow t = findOwned(user, id, true, "TRANSFER_CANCEL");
		requireOpen(t, now, "TRANSFER_CANCEL");
		jdbc.sql("UPDATE transfers SET status = 'CANCELLED', updated_at = :now WHERE id = :id")
			.param("now", utc(now))
			.param("id", id)
			.update();
		closeOpenChallenges(id, "TRANSFER_CLOSED", now);
		audit.record(user.id(), "TRANSFER_CANCEL", "SUCCESS", null, id);
		return load(id).view(now);
	}

	// ------------------------------------------------------------- challenge

	/** Issues the text to sign. Any earlier open challenge for the transfer is closed. */
	@Transactional
	public ChallengeView challenge(AuthUser user, UUID id) {
		Instant now = clock.instant();
		TransferRow t = findOwned(user, id, true, "CHALLENGE_ISSUE");
		requireOpen(t, now, "CHALLENGE_ISSUE");
		closeOpenChallenges(id, "SUPERSEDED", now);

		UUID challengeId = UUID.randomUUID();
		byte[] nonce = Crypto.randomBytes(32);
		Instant latest = now.plus(props.challengeTtl());
		// whole seconds, so the timestamp reads back identically from the database
		Instant expiresAt = (latest.isBefore(t.expiresAt()) ? latest : t.expiresAt()).truncatedTo(ChronoUnit.SECONDS);
		jdbc.sql("""
				INSERT INTO approval_challenges (id, transfer_id, transfer_version, nonce, created_at, expires_at)
				VALUES (:id, :transfer, :version, :nonce, :now, :expiresAt)""")
			.param("id", challengeId)
			.param("transfer", id)
			.param("version", t.version())
			.param("nonce", nonce)
			.param("now", utc(now))
			.param("expiresAt", utc(expiresAt))
			.update();
		audit.record(user.id(), "CHALLENGE_ISSUE", "SUCCESS", null, id);
		return new ChallengeView(challengeId, id, ApprovalPayload.build(challengeId, expiresAt, nonce, t), expiresAt);
	}

	// --------------------------------------------------------------- approve

	/**
	 * Verifies the approval and executes the transfer in one transaction. Every
	 * outcome, including a refusal that changes state (a failed signature
	 * counts towards closing the challenge), is committed together with the
	 * idempotency record.
	 */
	@Transactional
	public StoredResponse approve(AuthUser user, UUID id, String key, ApproveRequest request) {
		return idempotency.run(user.id(), key, "POST /api/transfers/" + id + "/approve", request, () -> {
			TransferRow t = findOwned(user, id, true, "TRANSFER_APPROVE");
			// read the clock after the lock: a request that had to wait is judged when it runs
			Instant now = clock.instant();

			if (t.isOverdue(now)) {
				expire(id, now);
				return refuse(user, load(id), now, 409, "transfer_expired", "The transfer expired", "REJECTED");
			}
			if (!t.isPending()) {
				return refuse(user, t, now, 409, "transfer_not_pending", "The transfer is " + t.status(),
						"REJECTED");
			}

			Optional<ChallengeRow> found = jdbc.sql("""
					SELECT id, transfer_version, nonce, expires_at, failed_attempts, close_reason
					FROM approval_challenges WHERE id = :id AND transfer_id = :transfer FOR UPDATE""")
				.param("id", request.challengeId())
				.param("transfer", id)
				.query((rs, i) -> new ChallengeRow(rs.getObject(1, UUID.class), rs.getInt(2), rs.getBytes(3),
						rs.getObject(4, OffsetDateTime.class).toInstant(), rs.getInt(5), rs.getString(6)))
				.optional();
			if (found.isEmpty()) {
				return refuse(user, t, now, 422, "challenge_invalid", "No such challenge for this transfer", "DENIED");
			}
			ChallengeRow challenge = found.get();
			if (challenge.closeReason() != null) {
				String code = "USED".equals(challenge.closeReason()) ? "challenge_already_used" : "challenge_closed";
				return refuse(user, t, now, 409, code, "The challenge is closed: " + challenge.closeReason(),
						"DENIED");
			}
			if (!now.isBefore(challenge.expiresAt())) {
				return refuse(user, t, now, 422, "challenge_expired", "Request a new challenge", "DENIED");
			}
			if (challenge.transferVersion() != t.version()) {
				return refuse(user, t, now, 409, "transfer_changed", "The transfer changed after the challenge",
						"DENIED");
			}

			Optional<DeviceRow> device = jdbc.sql("""
					SELECT id, public_key, revoked_at IS NOT NULL FROM devices
					WHERE id = :id AND user_id = :user FOR SHARE""")
				.param("id", request.deviceId())
				.param("user", user.id())
				.query((rs, i) -> new DeviceRow(rs.getObject(1, UUID.class), rs.getBytes(2), rs.getBoolean(3)))
				.optional();
			if (device.isEmpty()) {
				return refuse(user, t, now, 422, "device_invalid", "Unknown approval device", "DENIED");
			}
			if (device.get().revoked()) {
				return refuse(user, t, now, 403, "device_revoked", "This approval device was revoked", "DENIED");
			}

			String payload = ApprovalPayload.build(challenge.id(), challenge.expiresAt(), challenge.nonce(), t);
			var publicKey = ApprovalKeys.parse(device.get().publicKey())
				.orElseThrow(() -> new IllegalStateException("stored key does not parse"));
			if (!ApprovalKeys.verify(publicKey, payload, decodeSignature(request.signature()))) {
				jdbc.sql("""
						UPDATE approval_challenges SET failed_attempts = failed_attempts + 1,
						    closed_at = CASE WHEN failed_attempts + 1 >= :max THEN :now END,
						    close_reason = CASE WHEN failed_attempts + 1 >= :max THEN 'TOO_MANY_FAILURES' END
						WHERE id = :id""")
					.param("max", MAX_SIGNATURE_FAILURES)
					.param("now", utc(now))
					.param("id", challenge.id())
					.update();
				return refuse(user, t, now, 422, "signature_invalid",
						"The signature does not match this transfer and challenge", "DENIED");
			}

			return execute(user, t, challenge, device.get().id());
		});
	}

	/**
	 * Moves the money. Both accounts are locked in a fixed order (by id), so two
	 * transfers between the same accounts in opposite directions cannot
	 * deadlock, and the balance read here cannot change before the update.
	 * NO KEY UPDATE is enough (no key changes) and, unlike FOR UPDATE, does not
	 * block the foreign-key checks of requests that create transfers.
	 */
	private StoredResponse execute(AuthUser user, TransferRow t, ChallengeRow challenge, UUID deviceId) {
		List<Balance> locked = jdbc.sql("""
				SELECT id, balance FROM accounts WHERE id IN (:source, :destination) ORDER BY id FOR NO KEY UPDATE""")
			.param("source", t.sourceId())
			.param("destination", t.destinationId())
			.query((rs, i) -> new Balance(rs.getObject(1, UUID.class), rs.getLong(2)))
			.list();
		long sourceBalance = locked.stream().filter(b -> b.id().equals(t.sourceId())).findFirst().orElseThrow().balance();
		long destinationBalance = locked.stream()
			.filter(b -> b.id().equals(t.destinationId()))
			.findFirst()
			.orElseThrow()
			.balance();

		// Waiting for the account locks takes time. The deadlines are checked
		// again at the moment the money would move, and that moment is recorded.
		Instant now = clock.instant();
		if (t.isOverdue(now)) {
			expire(t.id(), now);
			return refuse(user, load(t.id()), now, 409, "transfer_expired", "The transfer expired", "REJECTED");
		}
		if (!now.isBefore(challenge.expiresAt())) {
			return refuse(user, t, now, 422, "challenge_expired", "Request a new challenge", "DENIED");
		}
		int closed = jdbc.sql("""
				UPDATE approval_challenges SET closed_at = :now, close_reason = 'USED'
				WHERE id = :id AND closed_at IS NULL""")
			.param("now", utc(now))
			.param("id", challenge.id())
			.update();
		if (closed != 1) {
			throw new IllegalStateException("challenge closed concurrently");
		}

		if (sourceBalance < t.amount()) {
			jdbc.sql("""
					UPDATE transfers SET status = 'FAILED', failure_reason = 'insufficient_funds', updated_at = :now
					WHERE id = :id""")
				.param("now", utc(now))
				.param("id", t.id())
				.update();
			return refuse(user, load(t.id()), now, 422, "insufficient_funds", "Not enough money in the source account",
					"REJECTED");
		}

		int debited = jdbc.sql("UPDATE accounts SET balance = balance - :amount WHERE id = :id AND balance >= :amount")
			.param("amount", t.amount())
			.param("id", t.sourceId())
			.update();
		if (debited != 1) {
			throw new IllegalStateException("debit refused");
		}
		jdbc.sql("UPDATE accounts SET balance = balance + :amount WHERE id = :id")
			.param("amount", t.amount())
			.param("id", t.destinationId())
			.update();
		insertEntry(t.sourceId(), t.id(), "DEBIT", -t.amount(), sourceBalance - t.amount(), now);
		insertEntry(t.destinationId(), t.id(), "CREDIT", t.amount(), destinationBalance + t.amount(), now);

		int executed = jdbc.sql("""
				UPDATE transfers SET status = 'EXECUTED', executed_at = :now, approved_device_id = :device,
				       approval_challenge_id = :challenge, updated_at = :now
				WHERE id = :id AND status = 'PENDING_APPROVAL' AND version = :version""")
			.param("now", utc(now))
			.param("device", deviceId)
			.param("challenge", challenge.id())
			.param("id", t.id())
			.param("version", t.version())
			.update();
		if (executed != 1) {
			throw new IllegalStateException("transfer changed during execution");
		}
		audit.record(user.id(), "TRANSFER_APPROVE", "SUCCESS", "executed", t.id());
		return json(200, load(t.id()).view(now));
	}

	// --------------------------------------------------------------- helpers

	private TransferRow findOwned(AuthUser user, UUID id, boolean lock, String action) {
		return jdbc.sql(TransferRow.SELECT + " WHERE t.id = :id AND t.owner_id = :owner" + (lock ? " FOR UPDATE OF t" : ""))
			.param("id", id)
			.param("owner", user.id())
			.query(TransferRow::map)
			.optional()
			.orElseThrow(() -> {
				boolean exists = jdbc.sql("SELECT EXISTS (SELECT 1 FROM transfers WHERE id = :id)")
					.param("id", id)
					.query(Boolean.class)
					.single();
				// same answer either way; the audit trail records which it was
				return new ApiException(HttpStatus.NOT_FOUND, "transfer_not_found", "No such transfer", action,
						exists ? "foreign_transfer" : "not_found", exists ? id : null);
			});
	}

	private TransferRow load(UUID id) {
		return jdbc.sql(TransferRow.SELECT + " WHERE t.id = :id").param("id", id).query(TransferRow::map).single();
	}

	private void requireOpen(TransferRow t, Instant now, String action) {
		if (t.isOverdue(now)) {
			throw new ApiException(HttpStatus.CONFLICT, "transfer_expired", "The transfer expired", action, "expired",
					t.id());
		}
		if (!t.isPending()) {
			throw new ApiException(HttpStatus.CONFLICT, "transfer_not_pending", "The transfer is " + t.status(), action,
					"not_pending", t.id());
		}
	}

	private UUID accountId(String number, String action) {
		return jdbc.sql("SELECT id FROM accounts WHERE number = :number")
			.param("number", number)
			.query(UUID.class)
			.optional()
			.orElseThrow(() -> new ApiException(HttpStatus.UNPROCESSABLE_CONTENT, "destination_account_invalid",
					"No account with this number", action, "unknown_destination", null));
	}

	private long checkAmount(long amount) {
		if (amount <= 0) {
			throw new ApiException(HttpStatus.UNPROCESSABLE_CONTENT, "amount_invalid", "amount must be positive");
		}
		if (amount > props.maxTransferAmount()) {
			throw new ApiException(HttpStatus.UNPROCESSABLE_CONTENT, "amount_over_limit",
					"amount is above the per-transfer limit of " + props.maxTransferAmount() + " VND");
		}
		return amount;
	}

	private void expire(UUID transferId, Instant now) {
		jdbc.sql("UPDATE transfers SET status = 'EXPIRED', updated_at = :now WHERE id = :id")
			.param("now", utc(now))
			.param("id", transferId)
			.update();
		closeOpenChallenges(transferId, "TRANSFER_CLOSED", now);
	}

	private void closeOpenChallenges(UUID transferId, String reason, Instant now) {
		jdbc.sql("""
				UPDATE approval_challenges SET closed_at = :now, close_reason = :reason
				WHERE transfer_id = :transfer AND closed_at IS NULL""")
			.param("now", utc(now))
			.param("reason", reason)
			.param("transfer", transferId)
			.update();
	}

	private void insertEntry(UUID accountId, UUID transferId, String kind, long amount, long balanceAfter,
			Instant now) {
		jdbc.sql("""
				INSERT INTO ledger_entries (account_id, transfer_id, kind, amount, balance_after, created_at)
				VALUES (:account, :transfer, :kind, :amount, :balanceAfter, :now)""")
			.param("account", accountId)
			.param("transfer", transferId)
			.param("kind", kind)
			.param("amount", amount)
			.param("balanceAfter", balanceAfter)
			.param("now", utc(now))
			.update();
	}

	private StoredResponse refuse(AuthUser user, TransferRow t, Instant now, int status, String code, String message,
			String outcome) {
		audit.record(user.id(), "TRANSFER_APPROVE", outcome, code, t.id());
		return json(status, new ErrorBody(code, message, null, t.view(now)));
	}

	private static byte[] decodeSignature(String signature) {
		try {
			return Base64.getDecoder().decode(signature);
		}
		catch (IllegalArgumentException e) {
			return null;
		}
	}

	private StoredResponse json(int status, Object body) {
		return new StoredResponse(status, json.writeValueAsString(body), false);
	}

	private static OffsetDateTime utc(Instant instant) {
		return instant.atOffset(ZoneOffset.UTC);
	}

}

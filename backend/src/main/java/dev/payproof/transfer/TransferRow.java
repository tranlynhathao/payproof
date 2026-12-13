package dev.payproof.transfer;

import java.sql.ResultSet;
import java.sql.SQLException;
import java.time.Instant;
import java.time.OffsetDateTime;
import java.util.UUID;

/** A transfer joined with the account numbers and the recipient's name. */
record TransferRow(UUID id, long ownerId, UUID sourceId, UUID destinationId, String sourceNumber,
		String destinationNumber, String destinationName, long amount, String currency, String memo, String status,
		int version, String failureReason, Instant createdAt, Instant expiresAt, Instant executedAt) {

	static final String SELECT = """
			SELECT t.id, t.owner_id, t.source_id, t.destination_id, s.number, d.number, du.display_name,
			       t.amount, t.currency, t.memo, t.status, t.version, t.failure_reason,
			       t.created_at, t.expires_at, t.executed_at
			FROM transfers t
			JOIN accounts s ON s.id = t.source_id
			JOIN accounts d ON d.id = t.destination_id
			JOIN users du ON du.id = d.owner_id
			""";

	static TransferRow map(ResultSet rs, int rowNum) throws SQLException {
		OffsetDateTime executed = rs.getObject(16, OffsetDateTime.class);
		return new TransferRow(rs.getObject(1, UUID.class), rs.getLong(2), rs.getObject(3, UUID.class),
				rs.getObject(4, UUID.class), rs.getString(5), rs.getString(6), rs.getString(7), rs.getLong(8),
				rs.getString(9), rs.getString(10), rs.getString(11), rs.getInt(12), rs.getString(13),
				rs.getObject(14, OffsetDateTime.class).toInstant(), rs.getObject(15, OffsetDateTime.class).toInstant(),
				executed == null ? null : executed.toInstant());
	}

	boolean isPending() {
		return "PENDING_APPROVAL".equals(status);
	}

	boolean isOverdue(Instant now) {
		return isPending() && !now.isBefore(expiresAt);
	}

	TransferView view(Instant now) {
		String shown = isOverdue(now) ? "EXPIRED" : status;
		return new TransferView(id, shown, sourceNumber, destinationNumber, destinationName, amount, currency, memo,
				version, failureReason, createdAt, expiresAt, executedAt);
	}

	record TransferView(UUID id, String status, String fromAccount, String toAccount, String toName, long amount,
			String currency, String memo, int version, String failureReason, Instant createdAt, Instant expiresAt,
			Instant executedAt) {
	}

}

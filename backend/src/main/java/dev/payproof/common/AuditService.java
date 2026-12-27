package dev.payproof.common;

import java.time.Clock;
import java.time.OffsetDateTime;
import java.time.ZoneOffset;
import java.util.UUID;

import org.slf4j.Logger;
import org.slf4j.LoggerFactory;
import org.slf4j.MDC;
import org.springframework.jdbc.core.simple.JdbcClient;
import org.springframework.stereotype.Service;

/**
 * Security-relevant events, written to the audit table (append-only for the
 * application role) and to the log as structured fields. Never pass tokens,
 * passwords, signatures or keys here.
 */
@Service
public class AuditService {

	private static final Logger log = LoggerFactory.getLogger("payproof.audit");

	private final JdbcClient jdbc;

	private final Clock clock;

	public AuditService(JdbcClient jdbc, Clock clock) {
		this.jdbc = jdbc;
		this.clock = clock;
	}

	public void record(Long userId, String action, String outcome, String reason, UUID transferId) {
		String requestId = MDC.get(RequestIdFilter.MDC_KEY);
		jdbc.sql("""
				INSERT INTO audit_events (at, request_id, user_id, action, outcome, reason, transfer_id, source)
				VALUES (:at, :requestId, :userId, :action, :outcome, :reason, :transferId, :source)""")
			.param("at", OffsetDateTime.now(clock).withOffsetSameInstant(ZoneOffset.UTC))
			.param("requestId", requestId)
			.param("userId", userId)
			.param("action", action)
			.param("outcome", outcome)
			.param("reason", reason)
			.param("transferId", transferId)
			.param("source", MDC.get(RequestIdFilter.SOURCE_KEY))
			.update();
		write(userId, action, outcome, reason, transferId);
	}

	/**
	 * Log line only, for events anyone can cause without an account (a request
	 * with a token that is not valid): a table row per request would let an
	 * anonymous client fill the audit table.
	 */
	public void logOnly(String action, String outcome, String reason) {
		write(null, action, outcome, reason, null);
	}

	private void write(Long userId, String action, String outcome, String reason, UUID transferId) {
		log.atInfo()
			.addKeyValue("audit.action", action)
			.addKeyValue("audit.outcome", outcome)
			.addKeyValue("audit.reason", reason)
			.addKeyValue("audit.user_id", userId)
			.addKeyValue("audit.transfer_id", transferId)
			.log("audit"); // request_id and source come from the MDC (RequestIdFilter)
	}

}

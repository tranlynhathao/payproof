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
				INSERT INTO audit_events (at, request_id, user_id, action, outcome, reason, transfer_id)
				VALUES (:at, :requestId, :userId, :action, :outcome, :reason, :transferId)""")
			.param("at", OffsetDateTime.now(clock).withOffsetSameInstant(ZoneOffset.UTC))
			.param("requestId", requestId)
			.param("userId", userId)
			.param("action", action)
			.param("outcome", outcome)
			.param("reason", reason)
			.param("transferId", transferId)
			.update();
		log.atInfo()
			.addKeyValue("audit.action", action)
			.addKeyValue("audit.outcome", outcome)
			.addKeyValue("audit.reason", reason)
			.addKeyValue("audit.user_id", userId)
			.addKeyValue("audit.transfer_id", transferId)
			.log("audit");
	}

}

package dev.payproof.common;

import java.util.UUID;

import org.springframework.http.HttpStatus;

/**
 * A request refused without changing state. The transaction rolls back; the
 * error handler then writes the audit event (if any) on its own.
 *
 * {@code code} and {@code message} go to the client; {@code auditReason} stays
 * internal, so a "not found" for someone else's transfer looks the same to the
 * caller as a transfer that does not exist.
 */
public class ApiException extends RuntimeException {

	private final HttpStatus status;
	private final String code;
	private final String auditAction;
	private final String auditReason;
	private final UUID transferId;

	public ApiException(HttpStatus status, String code, String message) {
		this(status, code, message, null, null, null);
	}

	public ApiException(HttpStatus status, String code, String message, String auditAction, String auditReason,
			UUID transferId) {
		super(message);
		this.status = status;
		this.code = code;
		this.auditAction = auditAction;
		this.auditReason = auditReason;
		this.transferId = transferId;
	}

	public HttpStatus status() {
		return status;
	}

	public String code() {
		return code;
	}

	public String auditAction() {
		return auditAction;
	}

	public String auditReason() {
		return auditReason;
	}

	public UUID transferId() {
		return transferId;
	}

}

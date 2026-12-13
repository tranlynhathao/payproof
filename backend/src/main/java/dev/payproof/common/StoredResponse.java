package dev.payproof.common;

/**
 * Outcome of an idempotent operation, kept as the exact JSON sent the first
 * time so that a retry with the same Idempotency-Key gets the same answer.
 */
public record StoredResponse(int status, String body, boolean replayed) {

	public StoredResponse asReplay() {
		return new StoredResponse(status, body, true);
	}

}

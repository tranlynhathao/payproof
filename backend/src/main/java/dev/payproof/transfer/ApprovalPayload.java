package dev.payproof.transfer;

import java.time.Instant;
import java.util.UUID;

import dev.payproof.common.Crypto;

/**
 * The exact text an approval key signs. It is rebuilt from the database when
 * the signature is checked, so a signature is valid only for the transfer, its
 * version, recipient and amount, and the challenge (nonce, expiry) it was made
 * for. The client shows these fields to the user before signing.
 */
final class ApprovalPayload {

	static final String HEADER = "PAYPROOF-APPROVAL-V1";

	private ApprovalPayload() {
	}

	static String build(UUID challengeId, Instant challengeExpiresAt, byte[] nonce, TransferRow t) {
		return String.join("\n", HEADER,
				"challenge:" + challengeId,
				"transfer:" + t.id(),
				"version:" + t.version(),
				"from:" + t.sourceNumber(),
				"to:" + t.destinationNumber(),
				"to_name:" + t.destinationName(),
				"amount:" + t.amount(),
				"currency:" + t.currency(),
				"nonce:" + Crypto.base64Url(nonce),
				"expires:" + challengeExpiresAt);
	}

}

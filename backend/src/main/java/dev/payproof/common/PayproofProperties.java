package dev.payproof.common;

import java.time.Duration;

import org.springframework.boot.context.properties.ConfigurationProperties;

@ConfigurationProperties("payproof")
public record PayproofProperties(
		Duration tokenTtl,
		Duration transferTtl,
		Duration challengeTtl,
		long maxTransferAmount,
		int maxDevices,
		int maxPendingTransfers,
		Lab lab) {

	public record Lab(boolean seed) {
	}

}

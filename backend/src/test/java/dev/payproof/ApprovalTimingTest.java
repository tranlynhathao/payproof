package dev.payproof;

import java.sql.Connection;
import java.time.Instant;
import java.time.OffsetDateTime;
import java.time.ZoneOffset;
import java.time.temporal.ChronoUnit;
import java.util.concurrent.ExecutorService;
import java.util.concurrent.Executors;
import java.util.concurrent.Future;
import java.util.concurrent.TimeUnit;

import org.junit.jupiter.api.Test;
import tools.jackson.databind.JsonNode;

import static org.assertj.core.api.Assertions.assertThat;

/**
 * Approvals that have to wait for an account locked by another transfer.
 * Waiting must not let a revoked key or an expired challenge move money.
 */
class ApprovalTimingTest extends IntegrationTest {

	@Test
	void revocationWaitsForAnApprovalThatAlreadyCheckedTheKey() throws Exception {
		TestUser payer = newUser(100_000);
		TestUser payee = newUser(0);
		Api api = login(payer);
		TestDevice device = api.registerDevice(payer.password());
		String id = api.createTransfer(payer.account(), payee.account(), 10_000);
		JsonNode challenge = api.challenge(id);

		ExecutorService pool = Executors.newFixedThreadPool(2);
		try (Connection otherTransfer = holdAccountLocks(payee.account())) {
			Future<Response> approval = pool.submit(() -> api.approve(id, challenge, device));
			awaitLockWaiters(1, "the approval waits for the payee account");
			Future<Response> revocation = pool.submit(() -> api.revokeDevice(device.id(), payer.password()));
			// the approval holds the key row, so the revocation cannot finish
			// first and leave an approval with a revoked key in flight
			awaitLockWaiters(2, "the revocation waits for the approval in progress");
			otherTransfer.rollback();

			assertThat(approval.get(10, TimeUnit.SECONDS).status()).isEqualTo(200);
			assertThat(revocation.get(10, TimeUnit.SECONDS).status()).isEqualTo(204);
		}
		finally {
			pool.shutdownNow();
		}
		String next = api.createTransfer(payer.account(), payee.account(), 10_000);
		assertThat(api.approve(next, api.challenge(next), device).error()).isEqualTo("device_revoked");
	}

	@Test
	void anApprovalThatWaitsPastTheChallengeExpiryIsRefused() throws Exception {
		TestUser payer = newUser(100_000);
		TestUser payee = newUser(0);
		Api api = login(payer);
		TestDevice device = api.registerDevice(payer.password());
		String id = api.createTransfer(payer.account(), payee.account(), 10_000);
		JsonNode challenge = api.challenge(id);

		// shorten the challenge to one or two seconds; the signed text carries the expiry
		Instant expiry = Instant.now().plusSeconds(2).truncatedTo(ChronoUnit.SECONDS);
		jdbc.sql("UPDATE approval_challenges SET expires_at = :e WHERE id = :c::uuid")
			.param("e", OffsetDateTime.ofInstant(expiry, ZoneOffset.UTC))
			.param("c", challenge.path("challengeId").asString())
			.update();
		String payload = challenge.path("payload").asString().replaceFirst("(?m)^expires:.*$", "expires:" + expiry);
		String signature = device.sign(payload);

		ExecutorService pool = Executors.newSingleThreadExecutor();
		try (Connection otherTransfer = holdAccountLocks(payee.account())) {
			Future<Response> approval = pool.submit(() -> api.approve(id, challenge, device, signature, key()));
			awaitLockWaiters(1, "the approval passed its checks and waits for the payee account");
			while (!Instant.now().isAfter(expiry.plusMillis(200))) {
				Thread.sleep(50);
			}
			otherTransfer.rollback();

			Response r = approval.get(10, TimeUnit.SECONDS);
			assertThat(r.status()).as(r.body().toString()).isEqualTo(422);
			assertThat(r.error()).isEqualTo("challenge_expired");
		}
		finally {
			pool.shutdownNow();
		}
		assertThat(balance(payer.account())).isEqualTo(100_000);
	}

}

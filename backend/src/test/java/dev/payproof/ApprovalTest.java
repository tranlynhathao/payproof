package dev.payproof;

import java.security.KeyPair;
import java.util.Base64;
import java.util.Map;

import tools.jackson.databind.JsonNode;
import org.junit.jupiter.api.Test;

import static org.assertj.core.api.Assertions.assertThat;

/**
 * TH-04 tampering after approval, TH-05 approval reuse, TH-09 stolen token,
 * TH-10 foreign or revoked keys: the approval is bound to one transfer
 * version, one challenge and one active key of the owner.
 */
class ApprovalTest extends IntegrationTest {

	@Test
	void validApprovalMovesTheMoneyOnce() {
		TestUser payer = newUser(1_000_000);
		TestUser payee = newUser(0);
		Api api = login(payer);
		TestDevice device = api.registerDevice(payer.password());

		String id = api.createTransfer(payer.account(), payee.account(), 200_000);
		JsonNode challenge = api.challenge(id);
		Response r = api.approve(id, challenge, device);

		assertThat(r.status()).as(r.body().toString()).isEqualTo(200);
		assertThat(r.body().path("status").asString()).isEqualTo("EXECUTED");
		assertThat(balance(payer.account())).isEqualTo(800_000);
		assertThat(balance(payee.account())).isEqualTo(200_000);
	}

	@Test
	void changingTheTransferVoidsTheOutstandingApproval() {
		TestUser payer = newUser(1_000_000);
		TestUser payee = newUser(0);
		TestUser attacker = newUser(0);
		Api api = login(payer);
		TestDevice device = api.registerDevice(payer.password());

		String id = api.createTransfer(payer.account(), payee.account(), 10_000);
		JsonNode challenge = api.challenge(id);
		String signature = device.sign(challenge.path("payload").asString());

		Response changed = api.patch("/api/transfers/" + id, Map.of("toAccount", attacker.account(), "amount", 900_000));
		assertThat(changed.body().path("version").asInt()).isEqualTo(2);

		Response r = api.approve(id, challenge, device, signature, key());
		assertThat(r.status()).isEqualTo(409);
		assertThat(r.error()).isEqualTo("challenge_closed");
		assertThat(balance(attacker.account())).isZero();
	}

	@Test
	void signatureMustCoverTheServersTextExactly() {
		TestUser payer = newUser(1_000_000);
		TestUser payee = newUser(0);
		Api api = login(payer);
		TestDevice device = api.registerDevice(payer.password());
		String id = api.createTransfer(payer.account(), payee.account(), 10_000);
		JsonNode challenge = api.challenge(id);

		String altered = challenge.path("payload").asString().replace("amount:10000", "amount:10");
		Response r = api.approve(id, challenge, device, device.sign(altered), key());
		assertThat(r.status()).isEqualTo(422);
		assertThat(r.error()).isEqualTo("signature_invalid");
	}

	@Test
	void challengeOfOneTransferCannotApproveAnother() {
		TestUser payer = newUser(5_000_000);
		TestUser payee = newUser(0);
		Api api = login(payer);
		TestDevice device = api.registerDevice(payer.password());
		String small = api.createTransfer(payer.account(), payee.account(), 1_000);
		String large = api.createTransfer(payer.account(), payee.account(), 4_000_000);
		JsonNode smallChallenge = api.challenge(small);

		Response r = api.approve(large, smallChallenge, device, device.sign(smallChallenge.path("payload").asString()), key());
		assertThat(r.status()).isEqualTo(422);
		assertThat(r.error()).isEqualTo("challenge_invalid");
		assertThat(balance(payer.account())).isEqualTo(5_000_000);
	}

	@Test
	void anotherUsersKeyOrARevokedKeyCannotApprove() {
		TestUser payer = newUser(1_000_000);
		TestUser other = newUser(0);
		TestUser payee = newUser(0);
		Api api = login(payer);
		TestDevice own = api.registerDevice(payer.password());
		TestDevice foreign = login(other).registerDevice(other.password());
		String id = api.createTransfer(payer.account(), payee.account(), 1_000);

		assertThat(api.approve(id, api.challenge(id), foreign).error()).isEqualTo("device_invalid");

		Response noPassword = api.revokeDevice(own.id(), "not-the-password");
		assertThat(noPassword.status()).isEqualTo(403);
		assertThat(noPassword.error()).isEqualTo("reauthentication_failed");
		assertThat(api.approve(id, api.challenge(id), own).status()).as("a failed revocation leaves the key active")
			.isEqualTo(200);

		String second = api.createTransfer(payer.account(), payee.account(), 1_000);
		assertThat(api.revokeDevice(own.id(), payer.password()).status()).isEqualTo(204);
		Response revoked = api.approve(second, api.challenge(second), own);
		assertThat(revoked.status()).isEqualTo(403);
		assertThat(revoked.error()).isEqualTo("device_revoked");
	}

	@Test
	void aNewChallengeSupersedesTheOldOne() {
		TestUser payer = newUser(1_000_000);
		TestUser payee = newUser(0);
		Api api = login(payer);
		TestDevice device = api.registerDevice(payer.password());
		String id = api.createTransfer(payer.account(), payee.account(), 1_000);
		JsonNode first = api.challenge(id);
		api.challenge(id);

		Response r = api.approve(id, first, device);
		assertThat(r.status()).isEqualTo(409);
		assertThat(r.error()).isEqualTo("challenge_closed");
	}

	@Test
	void expiredChallengeAndExpiredTransferAreRefused() {
		TestUser payer = newUser(1_000_000);
		TestUser payee = newUser(0);
		Api api = login(payer);
		TestDevice device = api.registerDevice(payer.password());
		String id = api.createTransfer(payer.account(), payee.account(), 1_000);

		JsonNode challenge = api.challenge(id);
		jdbc.sql("UPDATE approval_challenges SET expires_at = now() - interval '1 second' WHERE transfer_id = :t::uuid")
			.param("t", id)
			.update();
		Response late = api.approve(id, challenge, device);
		assertThat(late.status()).isEqualTo(422);
		assertThat(late.error()).isEqualTo("challenge_expired");

		JsonNode fresh = api.challenge(id);
		jdbc.sql("UPDATE transfers SET expires_at = now() - interval '1 second' WHERE id = :t::uuid").param("t", id).update();
		Response expired = api.approve(id, fresh, device);
		assertThat(expired.status()).isEqualTo(409);
		assertThat(expired.error()).isEqualTo("transfer_expired");
		assertThat(jdbc.sql("SELECT status FROM transfers WHERE id = :t::uuid").param("t", id).query(String.class).single())
			.isEqualTo("EXPIRED");
	}

	@Test
	void threeBadSignaturesCloseTheChallenge() {
		TestUser payer = newUser(1_000_000);
		TestUser payee = newUser(0);
		Api api = login(payer);
		TestDevice device = api.registerDevice(payer.password());
		String id = api.createTransfer(payer.account(), payee.account(), 1_000);
		JsonNode challenge = api.challenge(id);

		for (int i = 0; i < 3; i++) {
			assertThat(api.approve(id, challenge, device, device.sign("wrong text " + i), key()).error())
				.isEqualTo("signature_invalid");
		}
		assertThat(api.approve(id, challenge, device).error()).isEqualTo("challenge_closed");
	}

	@Test
	void registeringAKeyNeedsThePasswordAndAP256Key() {
		TestUser user = newUser(0);
		Api api = login(user);
		String p256 = Base64.getEncoder().encodeToString(newKeyPair("secp256r1").getPublic().getEncoded());
		KeyPair p384 = newKeyPair("secp384r1");

		Response noPassword = api.post("/api/devices", Map.of("label", "x", "publicKey", p256, "password", "wrong-password"));
		assertThat(noPassword.status()).isEqualTo(403);

		Response wrongCurve = api.post("/api/devices", Map.of("label", "x", "publicKey",
				Base64.getEncoder().encodeToString(p384.getPublic().getEncoded()), "password", user.password()));
		assertThat(wrongCurve.status()).isEqualTo(422);
		assertThat(wrongCurve.error()).isEqualTo("public_key_invalid");

		assertThat(count("SELECT count(*) FROM devices WHERE user_id = " + user.id())).isZero();
	}

	@Test
	void clientCannotSetServerOwnedFields() {
		TestUser payer = newUser(1_000_000);
		TestUser payee = newUser(0);
		Api api = login(payer);
		Response r = api.post("/api/transfers", Map.of("fromAccount", payer.account(), "toAccount", payee.account(),
				"amount", 1_000, "status", "EXECUTED"), key());
		assertThat(r.status()).isEqualTo(400);
		assertThat(count("SELECT count(*) FROM transfers WHERE owner_id = " + payer.id())).isZero();
	}

}

package dev.payproof;

import java.util.Map;

import tools.jackson.databind.JsonNode;
import org.junit.jupiter.api.Test;

import static org.assertj.core.api.Assertions.assertThat;

/** TH-01: every transfer, account and device operation is limited to its owner. */
class ObjectAuthorizationTest extends IntegrationTest {

	@Test
	void anotherUsersTransferIsNotFoundForEveryOperation() {
		TestUser owner = newUser(1_000_000);
		TestUser other = newUser(1_000_000);
		TestUser payee = newUser(0);
		Api ownerApi = login(owner);
		Api otherApi = login(other);
		TestDevice otherDevice = otherApi.registerDevice(other.password());

		String id = ownerApi.createTransfer(owner.account(), payee.account(), 50_000);
		JsonNode challenge = ownerApi.challenge(id);

		assertThat(otherApi.get("/api/transfers/" + id).status()).isEqualTo(404);
		assertThat(otherApi.patch("/api/transfers/" + id, Map.of("toAccount", other.account())).status()).isEqualTo(404);
		assertThat(otherApi.post("/api/transfers/" + id + "/challenge", null).status()).isEqualTo(404);
		assertThat(otherApi.post("/api/transfers/" + id + "/cancel", null).status()).isEqualTo(404);
		assertThat(otherApi.approve(id, challenge, otherDevice).status()).isEqualTo(404);
		assertThat(otherApi.get("/api/transfers").body().size()).isZero();

		JsonNode after = ownerApi.get("/api/transfers/" + id).body();
		assertThat(after.path("status").asString()).isEqualTo("PENDING_APPROVAL");
		assertThat(after.path("toAccount").asString()).isEqualTo(payee.account());
		assertThat(after.path("version").asInt()).isEqualTo(1);
		assertThat(balance(owner.account())).isEqualTo(1_000_000);

		// the refusals are visible to defenders even though the caller only saw 404
		assertThat(count("SELECT count(*) FROM audit_events WHERE user_id = " + other.id()
				+ " AND reason = 'foreign_transfer' AND transfer_id = '" + id + "'"))
			.isEqualTo(5);
	}

	@Test
	void cannotSpendFromOrReadAnotherUsersAccount() {
		TestUser victim = newUser(1_000_000);
		TestUser attacker = newUser(0);
		Api api = login(attacker);

		Response spend = api.post("/api/transfers",
				Map.of("fromAccount", victim.account(), "toAccount", attacker.account(), "amount", 1_000), key());
		assertThat(spend.status()).isEqualTo(422);
		assertThat(spend.error()).isEqualTo("source_account_invalid");
		assertThat(api.get("/api/accounts/" + victim.account() + "/entries").status()).isEqualTo(404);
		assertThat(balance(victim.account())).isEqualTo(1_000_000);
	}

	@Test
	void cannotRevokeAnotherUsersDevice() {
		TestUser owner = newUser(0);
		TestUser other = newUser(0);
		TestDevice device = login(owner).registerDevice(owner.password());
		assertThat(login(other).revokeDevice(device.id(), other.password()).status()).isEqualTo(404);
		assertThat(count("SELECT count(*) FROM devices WHERE id = '" + device.id() + "' AND revoked_at IS NULL"))
			.isEqualTo(1);
	}

}

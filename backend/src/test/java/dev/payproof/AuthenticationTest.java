package dev.payproof;

import java.util.Map;

import dev.payproof.common.Crypto;
import org.junit.jupiter.api.Test;
import org.junit.jupiter.api.extension.ExtendWith;

import org.springframework.boot.test.system.CapturedOutput;
import org.springframework.boot.test.system.OutputCaptureExtension;

import static org.assertj.core.api.Assertions.assertThat;

/** TH-11 password guessing, TH-12 session lifetime, TH-15 token storage. */
class AuthenticationTest extends IntegrationTest {

	private Response login(String username, String password) {
		return anonymous().post("/api/auth/login", Map.of("username", username, "password", password));
	}

	@Test
	void unknownUserAndWrongPasswordGetTheSameAnswer() {
		TestUser user = newUser(0);
		Response wrong = login(user.username(), "not-the-password");
		Response unknown = login("nobody_here", "not-the-password");
		assertThat(wrong.status()).isEqualTo(401);
		assertThat(unknown.status()).isEqualTo(401);
		assertThat(wrong.body()).isEqualTo(unknown.body());
	}

	@Test
	void fiveWrongPasswordsLockTheAccountEvenForTheRightPassword() {
		TestUser user = newUser(0);
		for (int i = 0; i < 5; i++) {
			assertThat(login(user.username(), "wrong-" + i).status()).isEqualTo(401);
		}
		assertThat(login(user.username(), user.password()).status()).isEqualTo(401);

		jdbc.sql("UPDATE users SET locked_until = now() - interval '1 second' WHERE id = :id").param("id", user.id()).update();
		assertThat(login(user.username(), user.password()).status()).isEqualTo(200);
		assertThat(count("SELECT count(*) FROM audit_events WHERE user_id = " + user.id() + " AND reason = 'account_locked'"))
			.isEqualTo(1);
	}

	@Test
	void oneWrongPasswordAfterTheLockExpiresStartsANewCount() {
		TestUser user = newUser(0);
		for (int i = 0; i < 5; i++) {
			assertThat(login(user.username(), "wrong-" + i).status()).isEqualTo(401);
		}
		jdbc.sql("UPDATE users SET locked_until = now() - interval '1 second' WHERE id = :id").param("id", user.id()).update();

		assertThat(login(user.username(), "wrong-again").status()).isEqualTo(401);
		assertThat(login(user.username(), user.password()).status())
			.as("one failure after the lock expired must not lock the account for another 15 minutes")
			.isEqualTo(200);
	}

	@Test
	void tokenStopsWorkingAfterLogoutAndAfterExpiry() {
		TestUser user = newUser(0);
		Api first = login(user);
		assertThat(first.get("/api/me").status()).isEqualTo(200);
		assertThat(first.post("/api/auth/logout", null).status()).isEqualTo(204);
		assertThat(first.get("/api/me").status()).isEqualTo(401);

		Api second = login(user);
		jdbc.sql("UPDATE api_tokens SET expires_at = now() - interval '1 second' WHERE user_id = :id AND revoked_at IS NULL")
			.param("id", user.id())
			.update();
		assertThat(second.get("/api/me").status()).isEqualTo(401);
	}

	@Test
	void failedLoginsForUnknownUsernamesRecordWhereTheyCameFrom() {
		long before = count("SELECT count(*) FROM audit_events WHERE reason = 'unknown_user' AND source = '127.0.0.1'");
		for (int i = 0; i < 3; i++) {
			assertThat(login("no_such_user_" + i, "Spring2026!").status()).isEqualTo(401);
		}
		assertThat(count("SELECT count(*) FROM audit_events WHERE reason = 'unknown_user' AND source = '127.0.0.1'"))
			.as("one password tried on many usernames has no user id to group by; the source is the only link")
			.isEqualTo(before + 3);
		assertThat(count("SELECT count(*) FROM audit_events WHERE source IS NULL")).isZero();
	}

	@Test
	@ExtendWith(OutputCaptureExtension.class)
	void aTokenThatIsNotValidIsLoggedWithoutTheTokenAndWithoutAnAuditRow(CapturedOutput output) {
		String token = Crypto.base64Url(Crypto.randomBytes(32));
		assertThat(new Api(token).get("/api/me").status()).isEqualTo(401);
		assertThat(output.getOut()).contains("\"audit.reason\":\"invalid_token\"").doesNotContain(token);
		assertThat(count("SELECT count(*) FROM audit_events WHERE reason = 'invalid_token'"))
			.as("anyone can send a bad token; a row per request would let them fill the table")
			.isZero();
	}

	@Test
	void onlyTheTokenHashIsStored() {
		TestUser user = newUser(0);
		Response r = login(user.username(), user.password());
		String token = r.body().path("token").asString();
		assertThat(count("SELECT count(*) FROM api_tokens WHERE user_id = " + user.id())).isEqualTo(1);
		String stored = jdbc.sql("SELECT encode(token_hash, 'base64') FROM api_tokens WHERE user_id = :id")
			.param("id", user.id())
			.query(String.class)
			.single();
		assertThat(stored).doesNotContain(token).hasSize(44);
	}

}

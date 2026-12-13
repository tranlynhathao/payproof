package dev.payproof;

import java.util.ArrayList;
import java.util.List;
import java.util.Map;
import java.util.concurrent.Callable;
import java.util.concurrent.ExecutorService;
import java.util.concurrent.Executors;
import java.util.concurrent.Future;

import tools.jackson.databind.JsonNode;
import org.junit.jupiter.api.Test;

import static org.assertj.core.api.Assertions.assertThat;

/** TH-06 replay, TH-07 duplicate execution on retry, TH-08 races and overdraft. */
class IdempotencyAndConcurrencyTest extends IntegrationTest {

	private static <T> List<T> parallel(List<Callable<T>> tasks) throws Exception {
		try (ExecutorService pool = Executors.newFixedThreadPool(tasks.size())) {
			List<Future<T>> futures = pool.invokeAll(tasks);
			List<T> results = new ArrayList<>();
			for (Future<T> f : futures) {
				results.add(f.get());
			}
			return results;
		}
	}

	@Test
	void retryWithTheSameKeyReplaysTheStoredResult() {
		TestUser payer = newUser(1_000_000);
		TestUser payee = newUser(0);
		Api api = login(payer);
		TestDevice device = api.registerDevice(payer.password());
		String id = api.createTransfer(payer.account(), payee.account(), 70_000);
		JsonNode challenge = api.challenge(id);
		String signature = device.sign(challenge.path("payload").asString());
		String key = key();

		Response first = api.approve(id, challenge, device, signature, key);
		Response retry = api.approve(id, challenge, device, signature, key);

		assertThat(first.status()).isEqualTo(200);
		assertThat(retry.status()).isEqualTo(200);
		assertThat(retry.headers().firstValue("Idempotent-Replayed")).hasValue("true");
		assertThat(retry.body()).isEqualTo(first.body());
		assertThat(balance(payee.account())).isEqualTo(70_000);
	}

	@Test
	void sameKeyWithADifferentBodyIsRefused() {
		TestUser payer = newUser(1_000_000);
		TestUser payee = newUser(0);
		Api api = login(payer);
		String key = key();
		assertThat(api.post("/api/transfers", Map.of("fromAccount", payer.account(), "toAccount", payee.account(),
				"amount", 1_000), key).status()).isEqualTo(201);
		Response other = api.post("/api/transfers", Map.of("fromAccount", payer.account(), "toAccount",
				payee.account(), "amount", 900_000), key);
		assertThat(other.status()).isEqualTo(422);
		assertThat(other.error()).isEqualTo("idempotency_key_reused");
		assertThat(count("SELECT count(*) FROM transfers WHERE owner_id = " + payer.id())).isEqualTo(1);
	}

	@Test
	void parallelCreatesWithOneKeyMakeOneTransfer() throws Exception {
		TestUser payer = newUser(1_000_000);
		TestUser payee = newUser(0);
		Api api = login(payer);
		String key = key();
		Map<String, Object> body = Map.of("fromAccount", payer.account(), "toAccount", payee.account(), "amount", 5_000);
		List<Callable<Response>> tasks = new ArrayList<>();
		for (int i = 0; i < 10; i++) {
			tasks.add(() -> api.post("/api/transfers", body, key));
		}
		List<Response> responses = parallel(tasks);
		assertThat(responses).allSatisfy(r -> assertThat(r.status()).isEqualTo(201));
		assertThat(responses.stream().map(r -> r.body().path("id").asString()).distinct()).hasSize(1);
		assertThat(count("SELECT count(*) FROM transfers WHERE owner_id = " + payer.id())).isEqualTo(1);
	}

	@Test
	void parallelApprovalsOfOneTransferExecuteOnce() throws Exception {
		TestUser payer = newUser(1_000_000);
		TestUser payee = newUser(0);
		Api api = login(payer);
		TestDevice device = api.registerDevice(payer.password());
		String id = api.createTransfer(payer.account(), payee.account(), 110_000);
		JsonNode challenge = api.challenge(id);
		String signature = device.sign(challenge.path("payload").asString());

		List<Callable<Response>> tasks = new ArrayList<>();
		for (int i = 0; i < 16; i++) {
			tasks.add(() -> api.approve(id, challenge, device, signature, key()));
		}
		List<Response> responses = parallel(tasks);

		assertThat(responses.stream().filter(r -> r.status() == 200)).hasSize(1);
		assertThat(responses).allSatisfy(r -> assertThat(r.status()).isIn(200, 409));
		assertThat(balance(payee.account())).isEqualTo(110_000);
		assertThat(balance(payer.account())).isEqualTo(890_000);
	}

	@Test
	void parallelApprovalsCannotOverdraw() throws Exception {
		TestUser payer = newUser(100_000);
		TestUser payee = newUser(0);
		Api api = login(payer);
		TestDevice device = api.registerDevice(payer.password());
		List<Callable<Response>> tasks = new ArrayList<>();
		for (int i = 0; i < 10; i++) {
			String id = api.createTransfer(payer.account(), payee.account(), 30_000);
			JsonNode challenge = api.challenge(id);
			tasks.add(() -> api.approve(id, challenge, device));
		}
		List<Response> responses = parallel(tasks);

		assertThat(responses.stream().filter(r -> r.status() == 200)).hasSize(3);
		assertThat(responses.stream().filter(r -> "insufficient_funds".equals(r.error()))).hasSize(7);
		assertThat(balance(payer.account())).isEqualTo(10_000);
		assertThat(balance(payee.account())).isEqualTo(90_000);
	}

	@Test
	void transfersInOppositeDirectionsDoNotDeadlock() throws Exception {
		TestUser a = newUser(1_000_000);
		TestUser b = newUser(1_000_000);
		Api apiA = login(a);
		Api apiB = login(b);
		TestDevice deviceA = apiA.registerDevice(a.password());
		TestDevice deviceB = apiB.registerDevice(b.password());
		List<Callable<Response>> tasks = new ArrayList<>();
		for (int i = 0; i < 10; i++) {
			String ab = apiA.createTransfer(a.account(), b.account(), 1_000);
			JsonNode cab = apiA.challenge(ab);
			tasks.add(() -> apiA.approve(ab, cab, deviceA));
			String ba = apiB.createTransfer(b.account(), a.account(), 2_000);
			JsonNode cba = apiB.challenge(ba);
			tasks.add(() -> apiB.approve(ba, cba, deviceB));
		}
		List<Response> responses = parallel(tasks);

		assertThat(responses).allSatisfy(r -> assertThat(r.status()).as(r.body().toString()).isEqualTo(200));
		assertThat(balance(a.account())).isEqualTo(1_000_000 - 10_000 + 20_000);
		assertThat(balance(b.account())).isEqualTo(1_000_000 + 10_000 - 20_000);
	}

}

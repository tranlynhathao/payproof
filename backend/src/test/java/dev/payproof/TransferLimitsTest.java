package dev.payproof;

import java.util.ArrayList;
import java.util.List;
import java.util.Map;
import java.util.concurrent.ExecutorService;
import java.util.concurrent.Executors;
import java.util.concurrent.Future;
import java.util.concurrent.TimeUnit;

import org.junit.jupiter.api.Test;

import static org.assertj.core.api.Assertions.assertThat;

/** Unbounded resource use (OWASP API4): one user cannot keep unlimited pending transfers. */
class TransferLimitsTest extends IntegrationTest {

	@Test
	void oneUserCannotKeepMoreThanTwentyTransfersPending() throws Exception {
		TestUser payer = newUser(1_000_000);
		TestUser payee = newUser(0);
		Api api = login(payer);
		Map<String, Object> body = Map.of("fromAccount", payer.account(), "toAccount", payee.account(), "amount", 1_000);

		ExecutorService pool = Executors.newFixedThreadPool(10);
		List<Future<Response>> futures = new ArrayList<>();
		for (int i = 0; i < 30; i++) {
			futures.add(pool.submit(() -> api.post("/api/transfers", body, key())));
		}
		List<Response> results = new ArrayList<>();
		for (Future<Response> f : futures) {
			results.add(f.get(30, TimeUnit.SECONDS));
		}
		pool.shutdown();

		assertThat(results).filteredOn(r -> r.status() == 201).hasSize(20);
		assertThat(results).filteredOn(r -> r.status() == 409)
			.hasSize(10)
			.allSatisfy(r -> assertThat(r.error()).isEqualTo("too_many_pending_transfers"));

		String one = api.get("/api/transfers").body().get(0).path("id").asString();
		assertThat(api.post("/api/transfers/" + one + "/cancel", null).status()).isEqualTo(200);
		assertThat(api.post("/api/transfers", body, key()).status()).as("cancelling frees a place").isEqualTo(201);
	}

}

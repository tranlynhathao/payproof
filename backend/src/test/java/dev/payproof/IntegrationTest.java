package dev.payproof;

import java.net.URI;
import java.net.http.HttpClient;
import java.net.http.HttpRequest;
import java.net.http.HttpResponse;
import java.nio.charset.StandardCharsets;
import java.security.KeyPair;
import java.security.KeyPairGenerator;
import java.security.PrivateKey;
import java.security.Signature;
import java.security.spec.ECGenParameterSpec;
import java.sql.Connection;
import java.sql.DriverManager;
import java.sql.PreparedStatement;
import java.sql.SQLException;
import java.time.OffsetDateTime;
import java.time.ZoneOffset;
import java.util.Base64;
import java.util.LinkedHashMap;
import java.util.Map;
import java.util.UUID;
import java.util.concurrent.atomic.AtomicInteger;

import org.junit.jupiter.api.AfterEach;
import org.testcontainers.postgresql.PostgreSQLContainer;
import org.testcontainers.utility.DockerImageName;
import org.testcontainers.utility.MountableFile;
import tools.jackson.databind.JsonNode;
import tools.jackson.databind.json.JsonMapper;

import org.springframework.beans.factory.annotation.Autowired;
import org.springframework.beans.factory.annotation.Value;
import org.springframework.boot.test.context.SpringBootTest;
import org.springframework.jdbc.core.simple.JdbcClient;
import org.springframework.security.crypto.password.PasswordEncoder;
import org.springframework.test.context.DynamicPropertyRegistry;
import org.springframework.test.context.DynamicPropertySource;

import static org.assertj.core.api.Assertions.assertThat;

/**
 * Runs the whole application over HTTP against a real PostgreSQL in a
 * container, set up with the same role script as the lab (db/init). Every
 * test creates its own users, so tests do not depend on each other, and the
 * ledger invariants are checked across the whole database after each test.
 */
@SpringBootTest(webEnvironment = SpringBootTest.WebEnvironment.RANDOM_PORT)
public abstract class IntegrationTest {

	static final String APP_DB_PASSWORD = "app-test-password";

	static final PostgreSQLContainer DB = new PostgreSQLContainer(DockerImageName.parse("postgres:18-alpine"))
		.withDatabaseName("payproof")
		.withEnv("PAYPROOF_MIGRATOR_PASSWORD", "migrator-test-password")
		.withEnv("PAYPROOF_APP_PASSWORD", APP_DB_PASSWORD)
		.withCopyFileToContainer(MountableFile.forHostPath("../db/init/01-roles.sh", 0755),
				"/docker-entrypoint-initdb.d/01-roles.sh");

	static {
		DB.start();
	}

	static String appJdbcUrl() {
		String url = DB.getJdbcUrl();
		return url + (url.contains("?") ? "&" : "?") + "currentSchema=payproof";
	}

	@DynamicPropertySource
	static void database(DynamicPropertyRegistry registry) {
		registry.add("spring.datasource.url", IntegrationTest::appJdbcUrl);
		registry.add("spring.datasource.password", () -> APP_DB_PASSWORD);
		registry.add("spring.flyway.password", () -> "migrator-test-password");
	}

	private static final AtomicInteger SEQUENCE = new AtomicInteger(1000);

	private static final HttpClient HTTP = HttpClient.newHttpClient();

	@Autowired
	protected JdbcClient jdbc;

	@Autowired
	protected JsonMapper json;

	@Autowired
	private PasswordEncoder encoder;

	@Value("${local.server.port}")
	private int port;

	// ------------------------------------------------------------ users

	protected record TestUser(long id, String username, String password, String account) {
	}

	protected TestUser newUser(long openingBalance) {
		int n = SEQUENCE.incrementAndGet();
		String username = "user" + n;
		String password = "test-password-" + n;
		String account = String.format("%04d-%04d", 1000 + n / 10000, n % 10000);
		OffsetDateTime now = OffsetDateTime.now(ZoneOffset.UTC);
		long id = jdbc.sql("""
				INSERT INTO users (username, display_name, password_hash, created_at)
				VALUES (:u, :d, :h, :now) RETURNING id""")
			.param("u", username)
			.param("d", "Test " + n)
			.param("h", encoder.encode(password))
			.param("now", now)
			.query(Long.class)
			.single();
		UUID accountId = UUID.randomUUID();
		jdbc.sql("INSERT INTO accounts (id, number, owner_id, currency, balance, created_at) VALUES (:id, :n, :o, 'VND', :b, :now)")
			.param("id", accountId)
			.param("n", account)
			.param("o", id)
			.param("b", openingBalance)
			.param("now", now)
			.update();
		if (openingBalance > 0) {
			jdbc.sql("INSERT INTO ledger_entries (account_id, kind, amount, balance_after, created_at) VALUES (:a, 'OPENING', :b, :b, :now)")
				.param("a", accountId)
				.param("b", openingBalance)
				.param("now", now)
				.update();
		}
		return new TestUser(id, username, password, account);
	}

	protected long balance(String account) {
		return jdbc.sql("SELECT balance FROM accounts WHERE number = :n").param("n", account).query(Long.class).single();
	}

	// -------------------------------------------------------------- HTTP

	protected record Response(int status, JsonNode body, java.net.http.HttpHeaders headers) {

		public String error() {
			return body.path("error").asString();
		}

	}

	protected class Api {

		private final String token;

		Api(String token) {
			this.token = token;
		}

		public Response get(String path) {
			return send("GET", path, null, Map.of());
		}

		public Response post(String path, Object body) {
			return send("POST", path, body, Map.of());
		}

		public Response post(String path, Object body, String idempotencyKey) {
			return send("POST", path, body, Map.of("Idempotency-Key", idempotencyKey));
		}

		public Response patch(String path, Object body) {
			return send("PATCH", path, body, Map.of());
		}

		public Response revokeDevice(String deviceId, String password) {
			return post("/api/devices/" + deviceId + "/revoke", Map.of("password", password));
		}

		public Response send(String method, String path, Object body, Map<String, String> headers) {
			HttpRequest.Builder b = HttpRequest.newBuilder(URI.create("http://127.0.0.1:" + port + path));
			if (token != null) {
				b.header("Authorization", "Bearer " + token);
			}
			headers.forEach(b::header);
			if (body == null) {
				b.method(method, HttpRequest.BodyPublishers.noBody());
			}
			else {
				b.header("Content-Type", "application/json");
				String text = body instanceof String s ? s : json.writeValueAsString(body);
				b.method(method, HttpRequest.BodyPublishers.ofString(text));
			}
			try {
				HttpResponse<String> r = HTTP.send(b.build(), HttpResponse.BodyHandlers.ofString(StandardCharsets.UTF_8));
				JsonNode node = r.body() == null || r.body().isEmpty() ? json.createObjectNode() : json.readTree(r.body());
				return new Response(r.statusCode(), node, r.headers());
			}
			catch (java.io.IOException e) {
				throw new java.io.UncheckedIOException(e);
			}
			catch (InterruptedException e) {
				Thread.currentThread().interrupt();
				throw new IllegalStateException(e);
			}
		}

		// ---- transfer helpers

		public String createTransfer(String from, String to, long amount) {
			Response r = post("/api/transfers", Map.of("fromAccount", from, "toAccount", to, "amount", amount), key());
			assertThat(r.status()).as(r.body().toString()).isEqualTo(201);
			return r.body().path("id").asString();
		}

		public JsonNode challenge(String transferId) {
			Response r = post("/api/transfers/" + transferId + "/challenge", null);
			assertThat(r.status()).as(r.body().toString()).isEqualTo(201);
			return r.body();
		}

		public Response approve(String transferId, JsonNode challenge, TestDevice device) {
			return approve(transferId, challenge, device, device.sign(challenge.path("payload").asString()), key());
		}

		public Response approve(String transferId, JsonNode challenge, TestDevice device, String signature,
				String idempotencyKey) {
			Map<String, Object> body = new LinkedHashMap<>();
			body.put("challengeId", challenge.path("challengeId").asString());
			body.put("deviceId", device.id());
			body.put("signature", signature);
			return post("/api/transfers/" + transferId + "/approve", body, idempotencyKey);
		}

		public TestDevice registerDevice(String password) {
			KeyPair pair = newKeyPair("secp256r1");
			Response r = post("/api/devices", Map.of("label", "junit", "publicKey",
					Base64.getEncoder().encodeToString(pair.getPublic().getEncoded()), "password", password));
			assertThat(r.status()).as(r.body().toString()).isEqualTo(201);
			return new TestDevice(r.body().path("id").asString(), pair.getPrivate());
		}

	}

	protected Api anonymous() {
		return new Api(null);
	}

	protected Api login(TestUser user) {
		Response r = anonymous().post("/api/auth/login", Map.of("username", user.username(), "password", user.password()));
		assertThat(r.status()).as(r.body().toString()).isEqualTo(200);
		return new Api(r.body().path("token").asString());
	}

	protected static String key() {
		return UUID.randomUUID().toString();
	}

	// ----------------------------------------------------- approval keys

	protected record TestDevice(String id, PrivateKey privateKey) {

		public String sign(String payload) {
			try {
				Signature s = Signature.getInstance("SHA256withECDSAinP1363Format");
				s.initSign(privateKey);
				s.update(payload.getBytes(StandardCharsets.UTF_8));
				return Base64.getEncoder().encodeToString(s.sign());
			}
			catch (java.security.GeneralSecurityException e) {
				throw new IllegalStateException(e);
			}
		}

	}

	protected static KeyPair newKeyPair(String curve) {
		try {
			KeyPairGenerator g = KeyPairGenerator.getInstance("EC");
			g.initialize(new ECGenParameterSpec(curve));
			return g.generateKeyPair();
		}
		catch (java.security.GeneralSecurityException e) {
			throw new IllegalStateException(e);
		}
	}

	// --------------------------------------------------------- invariants

	/** The financial invariants, checked over the whole database after every test. */
	@AfterEach
	void ledgerIsConsistent() {
		assertThat(count("""
				SELECT count(*) FROM accounts a
				WHERE a.balance <> (SELECT coalesce(sum(e.amount), 0) FROM ledger_entries e WHERE e.account_id = a.id)"""))
			.as("every balance equals the sum of its ledger entries")
			.isZero();
		assertThat(count("""
				SELECT count(*) FROM (SELECT transfer_id FROM ledger_entries WHERE transfer_id IS NOT NULL
				                      GROUP BY transfer_id HAVING sum(amount) <> 0 OR count(*) <> 2) x"""))
			.as("each executed transfer is one debit and one equal credit")
			.isZero();
		assertThat(count("""
				SELECT count(*) FROM transfers t WHERE (t.status = 'EXECUTED')
				    <> EXISTS (SELECT 1 FROM ledger_entries e WHERE e.transfer_id = t.id)"""))
			.as("money moved if and only if the transfer is EXECUTED")
			.isZero();
	}

	protected long count(String sql) {
		return jdbc.sql(sql).query(Long.class).single();
	}

	// ------------------------------------------------------ lock control

	/**
	 * Locks the given accounts in a separate transaction, as a slow concurrent
	 * transfer would, and keeps them locked until the connection is closed.
	 */
	protected Connection holdAccountLocks(String... numbers) throws SQLException {
		Connection c = DriverManager.getConnection(appJdbcUrl(), "payproof_app", APP_DB_PASSWORD);
		c.setAutoCommit(false);
		try (PreparedStatement s = c.prepareStatement(
				"SELECT 1 FROM accounts WHERE number = ANY (?) FOR NO KEY UPDATE")) {
			s.setArray(1, c.createArrayOf("text", numbers));
			s.executeQuery().close();
		}
		return c;
	}

	/** Waits until this many database sessions are blocked on a row lock. */
	protected void awaitLockWaiters(int n, String what) throws InterruptedException {
		long deadline = System.nanoTime() + 3_000_000_000L;
		while (count("SELECT count(*) FROM pg_stat_activity WHERE wait_event_type = 'Lock'") < n) {
			if (System.nanoTime() > deadline) {
				throw new AssertionError("expected " + n + " session(s) waiting for a lock: " + what);
			}
			Thread.sleep(20);
		}
	}

}

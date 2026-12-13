package dev.payproof;

import java.sql.Connection;
import java.sql.DriverManager;
import java.sql.SQLException;
import java.sql.Statement;

import org.junit.jupiter.params.ParameterizedTest;
import org.junit.jupiter.params.provider.ValueSource;

import static org.assertj.core.api.Assertions.assertThatThrownBy;

/**
 * TH-15: if the application's database credentials leak (or SQL injection is
 * found later), the role cannot rewrite history or change the schema.
 */
class DatabasePrivilegesTest extends IntegrationTest {

	@ParameterizedTest
	@ValueSource(strings = {
			"UPDATE ledger_entries SET amount = amount * 2",
			"DELETE FROM ledger_entries",
			"TRUNCATE ledger_entries",
			"UPDATE audit_events SET outcome = 'SUCCESS'",
			"DELETE FROM audit_events",
			"DELETE FROM transfers",
			"ALTER TABLE accounts DROP CONSTRAINT accounts_balance_check",
			"CREATE TABLE stash (x int)",
			"DROP TABLE transfers",
			"UPDATE users SET password_hash = 'x'",
			"UPDATE devices SET public_key = decode('00', 'hex')" })
	void applicationRoleCannot(String sql) throws SQLException {
		try (Connection c = DriverManager.getConnection(appJdbcUrl(), "payproof_app", APP_DB_PASSWORD);
				Statement s = c.createStatement()) {
			assertThatThrownBy(() -> s.execute(sql)).isInstanceOf(SQLException.class)
				.satisfies(e -> org.assertj.core.api.Assertions.assertThat(((SQLException) e).getSQLState())
					.isIn("42501", "42P01"));
		}
	}

}

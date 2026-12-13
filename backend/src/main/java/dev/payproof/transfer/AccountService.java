package dev.payproof.transfer;

import java.time.Instant;
import java.time.OffsetDateTime;
import java.util.List;
import java.util.UUID;

import dev.payproof.common.ApiException;
import dev.payproof.security.AuthUser;

import org.springframework.http.HttpStatus;
import org.springframework.jdbc.core.simple.JdbcClient;
import org.springframework.stereotype.Service;

@Service
public class AccountService {

	private final JdbcClient jdbc;

	public AccountService(JdbcClient jdbc) {
		this.jdbc = jdbc;
	}

	public record AccountView(String number, String currency, long balance) {
	}

	public record EntryView(long id, String kind, long amount, long balanceAfter, UUID transferId, Instant at) {
	}

	public List<AccountView> listOwned(AuthUser user) {
		return jdbc.sql("SELECT number, currency, balance FROM accounts WHERE owner_id = :owner ORDER BY number")
			.param("owner", user.id())
			.query((rs, i) -> new AccountView(rs.getString(1), rs.getString(2), rs.getLong(3)))
			.list();
	}

	/** Statement of one of the caller's accounts, newest first. */
	public List<EntryView> entries(AuthUser user, String number) {
		UUID accountId = jdbc.sql("SELECT id FROM accounts WHERE number = :number AND owner_id = :owner")
			.param("number", number)
			.param("owner", user.id())
			.query(UUID.class)
			.optional()
			.orElseThrow(() -> new ApiException(HttpStatus.NOT_FOUND, "account_not_found", "No such account",
					"ACCOUNT_READ", "not_found_or_foreign", null));
		return jdbc.sql("""
				SELECT id, kind, amount, balance_after, transfer_id, created_at
				FROM ledger_entries WHERE account_id = :account ORDER BY id DESC LIMIT 100""")
			.param("account", accountId)
			.query((rs, i) -> new EntryView(rs.getLong(1), rs.getString(2), rs.getLong(3), rs.getLong(4),
					rs.getObject(5, UUID.class), rs.getObject(6, OffsetDateTime.class).toInstant()))
			.list();
	}

}

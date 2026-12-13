package dev.payproof.transfer;

import java.util.List;
import java.util.UUID;

import dev.payproof.common.StoredResponse;
import dev.payproof.security.AuthUser;
import dev.payproof.transfer.AccountService.EntryView;
import dev.payproof.transfer.TransferRow.TransferView;
import dev.payproof.transfer.TransferService.ApproveRequest;
import dev.payproof.transfer.TransferService.ChallengeView;
import dev.payproof.transfer.TransferService.CreateTransferRequest;
import dev.payproof.transfer.TransferService.UpdateTransferRequest;
import jakarta.validation.Valid;

import org.springframework.http.HttpStatus;
import org.springframework.http.MediaType;
import org.springframework.http.ResponseEntity;
import org.springframework.security.core.annotation.AuthenticationPrincipal;
import org.springframework.web.bind.annotation.GetMapping;
import org.springframework.web.bind.annotation.PatchMapping;
import org.springframework.web.bind.annotation.PathVariable;
import org.springframework.web.bind.annotation.PostMapping;
import org.springframework.web.bind.annotation.RequestBody;
import org.springframework.web.bind.annotation.RequestHeader;
import org.springframework.web.bind.annotation.RequestMapping;
import org.springframework.web.bind.annotation.ResponseStatus;
import org.springframework.web.bind.annotation.RestController;

@RestController
@RequestMapping("/api")
public class TransferController {

	private final TransferService transfers;

	private final AccountService accounts;

	public TransferController(TransferService transfers, AccountService accounts) {
		this.transfers = transfers;
		this.accounts = accounts;
	}

	@PostMapping("/transfers")
	public ResponseEntity<String> create(@AuthenticationPrincipal AuthUser user,
			@RequestHeader(name = "Idempotency-Key", required = false) String key,
			@Valid @RequestBody CreateTransferRequest request) {
		return toEntity(transfers.create(user, key, request));
	}

	@GetMapping("/transfers")
	public List<TransferView> list(@AuthenticationPrincipal AuthUser user) {
		return transfers.list(user);
	}

	@GetMapping("/transfers/{id}")
	public TransferView get(@AuthenticationPrincipal AuthUser user, @PathVariable UUID id) {
		return transfers.get(user, id);
	}

	@PatchMapping("/transfers/{id}")
	public TransferView update(@AuthenticationPrincipal AuthUser user, @PathVariable UUID id,
			@Valid @RequestBody UpdateTransferRequest request) {
		return transfers.update(user, id, request);
	}

	@PostMapping("/transfers/{id}/challenge")
	@ResponseStatus(HttpStatus.CREATED)
	public ChallengeView challenge(@AuthenticationPrincipal AuthUser user, @PathVariable UUID id) {
		return transfers.challenge(user, id);
	}

	@PostMapping("/transfers/{id}/approve")
	public ResponseEntity<String> approve(@AuthenticationPrincipal AuthUser user, @PathVariable UUID id,
			@RequestHeader(name = "Idempotency-Key", required = false) String key,
			@Valid @RequestBody ApproveRequest request) {
		return toEntity(transfers.approve(user, id, key, request));
	}

	@PostMapping("/transfers/{id}/cancel")
	public TransferView cancel(@AuthenticationPrincipal AuthUser user, @PathVariable UUID id) {
		return transfers.cancel(user, id);
	}

	@GetMapping("/accounts/{number}/entries")
	public List<EntryView> entries(@AuthenticationPrincipal AuthUser user, @PathVariable String number) {
		return accounts.entries(user, number);
	}

	private static ResponseEntity<String> toEntity(StoredResponse response) {
		var builder = ResponseEntity.status(response.status()).contentType(MediaType.APPLICATION_JSON);
		if (response.replayed()) {
			builder.header("Idempotent-Replayed", "true");
		}
		return builder.body(response.body());
	}

}

package dev.payproof.security;

import java.util.List;
import java.util.UUID;

import dev.payproof.security.DeviceService.DeviceView;
import dev.payproof.transfer.AccountService;
import dev.payproof.transfer.AccountService.AccountView;
import jakarta.validation.Valid;
import jakarta.validation.constraints.NotBlank;
import jakarta.validation.constraints.Pattern;
import jakarta.validation.constraints.Size;

import org.springframework.http.HttpStatus;
import org.springframework.security.core.annotation.AuthenticationPrincipal;
import org.springframework.security.core.context.SecurityContextHolder;
import org.springframework.web.bind.annotation.GetMapping;
import org.springframework.web.bind.annotation.PathVariable;
import org.springframework.web.bind.annotation.PostMapping;
import org.springframework.web.bind.annotation.RequestBody;
import org.springframework.web.bind.annotation.RequestMapping;
import org.springframework.web.bind.annotation.ResponseStatus;
import org.springframework.web.bind.annotation.RestController;

@RestController
@RequestMapping("/api")
public class AuthController {

	private final AuthService auth;

	private final DeviceService devices;

	private final AccountService accounts;

	public AuthController(AuthService auth, DeviceService devices, AccountService accounts) {
		this.auth = auth;
		this.devices = devices;
		this.accounts = accounts;
	}

	public record LoginRequest(@NotBlank @Size(max = 32) String username, @NotBlank @Size(max = 128) String password) {
	}

	public record MeView(String username, String displayName, List<AccountView> accounts) {
	}

	public record RegisterDeviceRequest(@NotBlank @Size(max = 40) @Pattern(regexp = "[^\\p{Cntrl}]*") String label,
			@NotBlank @Size(max = 300) String publicKey, @NotBlank @Size(max = 128) String password) {
	}

	@PostMapping("/auth/login")
	public AuthService.LoginResult login(@Valid @RequestBody LoginRequest request) {
		return auth.login(request.username(), request.password());
	}

	@PostMapping("/auth/logout")
	@ResponseStatus(HttpStatus.NO_CONTENT)
	public void logout(@AuthenticationPrincipal AuthUser user) {
		String token = (String) SecurityContextHolder.getContext().getAuthentication().getCredentials();
		auth.logout(user, token);
	}

	@GetMapping("/me")
	public MeView me(@AuthenticationPrincipal AuthUser user) {
		return new MeView(user.username(), user.displayName(), accounts.listOwned(user));
	}

	@GetMapping("/devices")
	public List<DeviceView> listDevices(@AuthenticationPrincipal AuthUser user) {
		return devices.list(user);
	}

	@PostMapping("/devices")
	@ResponseStatus(HttpStatus.CREATED)
	public DeviceView registerDevice(@AuthenticationPrincipal AuthUser user,
			@Valid @RequestBody RegisterDeviceRequest request) {
		return devices.register(user, request.label(), request.publicKey(), request.password());
	}

	public record RevokeDeviceRequest(@NotBlank @Size(max = 128) String password) {
	}

	@PostMapping("/devices/{id}/revoke")
	@ResponseStatus(HttpStatus.NO_CONTENT)
	public void revokeDevice(@AuthenticationPrincipal AuthUser user, @PathVariable UUID id,
			@Valid @RequestBody RevokeDeviceRequest request) {
		devices.revoke(user, id, request.password());
	}

}

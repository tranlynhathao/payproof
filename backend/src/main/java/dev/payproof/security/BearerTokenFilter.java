package dev.payproof.security;

import java.io.IOException;
import java.util.List;

import jakarta.servlet.FilterChain;
import jakarta.servlet.ServletException;
import jakarta.servlet.http.HttpServletRequest;
import jakarta.servlet.http.HttpServletResponse;

import org.springframework.security.authentication.UsernamePasswordAuthenticationToken;
import org.springframework.security.core.authority.SimpleGrantedAuthority;
import org.springframework.security.core.context.SecurityContextHolder;
import org.springframework.web.filter.OncePerRequestFilter;

/**
 * Reads "Authorization: Bearer <token>" and, if the token is valid, sets the
 * caller. An invalid token leaves the request anonymous; protected endpoints
 * then answer 401. Not a @Component, so it runs only inside the security chain.
 */
class BearerTokenFilter extends OncePerRequestFilter {

	private static final String PREFIX = "Bearer ";

	private final AuthService auth;

	BearerTokenFilter(AuthService auth) {
		this.auth = auth;
	}

	@Override
	protected void doFilterInternal(HttpServletRequest request, HttpServletResponse response, FilterChain chain)
			throws ServletException, IOException {
		String header = request.getHeader("Authorization");
		if (header != null && header.startsWith(PREFIX)) {
			String token = header.substring(PREFIX.length()).trim();
			auth.authenticate(token).ifPresentOrElse(user -> {
				var authentication = UsernamePasswordAuthenticationToken.authenticated(user, token,
						List.of(new SimpleGrantedAuthority("ROLE_USER")));
				SecurityContextHolder.getContext().setAuthentication(authentication);
			}, auth::tokenRejected);
		}
		chain.doFilter(request, response);
	}

}

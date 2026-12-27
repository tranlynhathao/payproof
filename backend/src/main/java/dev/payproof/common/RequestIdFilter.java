package dev.payproof.common;

import java.io.IOException;
import java.util.UUID;

import jakarta.servlet.FilterChain;
import jakarta.servlet.ServletException;
import jakarta.servlet.http.HttpServletRequest;
import jakarta.servlet.http.HttpServletResponse;

import org.slf4j.MDC;
import org.springframework.core.Ordered;
import org.springframework.core.annotation.Order;
import org.springframework.stereotype.Component;
import org.springframework.web.filter.OncePerRequestFilter;

/**
 * Gives every request a server-generated id, used in logs, audit events and the
 * response, and records the peer address as the event source. The address is
 * the TCP peer: behind a reverse proxy it is the proxy, and a forwarded header
 * must only be trusted from that proxy (not done here; the lab has none).
 */
@Component
@Order(Ordered.HIGHEST_PRECEDENCE)
public class RequestIdFilter extends OncePerRequestFilter {

	public static final String MDC_KEY = "request_id";

	public static final String SOURCE_KEY = "source";

	@Override
	protected void doFilterInternal(HttpServletRequest request, HttpServletResponse response, FilterChain chain)
			throws ServletException, IOException {
		String id = UUID.randomUUID().toString();
		MDC.put(MDC_KEY, id);
		MDC.put(SOURCE_KEY, request.getRemoteAddr());
		response.setHeader("X-Request-Id", id);
		try {
			chain.doFilter(request, response);
		}
		finally {
			MDC.remove(MDC_KEY);
			MDC.remove(SOURCE_KEY);
		}
	}

}

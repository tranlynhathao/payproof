package dev.payproof.common;

import java.util.List;

import dev.payproof.security.AuthUser;
import org.slf4j.Logger;
import org.slf4j.LoggerFactory;

import org.springframework.http.HttpStatus;
import org.springframework.http.ResponseEntity;
import org.springframework.http.converter.HttpMessageNotReadableException;
import org.springframework.security.core.Authentication;
import org.springframework.security.core.context.SecurityContextHolder;
import org.springframework.web.HttpMediaTypeNotSupportedException;
import org.springframework.web.HttpRequestMethodNotSupportedException;
import org.springframework.web.bind.MethodArgumentNotValidException;
import org.springframework.web.bind.annotation.ExceptionHandler;
import org.springframework.web.bind.annotation.RestControllerAdvice;
import org.springframework.web.method.annotation.MethodArgumentTypeMismatchException;
import org.springframework.web.servlet.resource.NoResourceFoundException;

/**
 * Maps errors to a small JSON body. Internal details (SQL, stack traces,
 * exception messages) are logged, never returned.
 */
@RestControllerAdvice
public class ApiErrorHandler {

	private static final Logger log = LoggerFactory.getLogger(ApiErrorHandler.class);

	private final AuditService audit;

	public ApiErrorHandler(AuditService audit) {
		this.audit = audit;
	}

	/** Runs after the request's transaction rolled back, so the audit event is written on its own. */
	@ExceptionHandler(ApiException.class)
	ResponseEntity<ErrorBody> api(ApiException e) {
		if (e.auditAction() != null) {
			audit.record(currentUserId(), e.auditAction(), "DENIED", e.auditReason(), e.transferId());
		}
		return ResponseEntity.status(e.status()).body(ErrorBody.of(e.code(), e.getMessage()));
	}

	@ExceptionHandler(MethodArgumentNotValidException.class)
	ResponseEntity<ErrorBody> invalid(MethodArgumentNotValidException e) {
		List<String> fields = e.getBindingResult().getFieldErrors().stream().map(f -> f.getField()).distinct().sorted().toList();
		return ResponseEntity.badRequest()
			.body(new ErrorBody("validation_failed", "Invalid value in: " + String.join(", ", fields), fields, null));
	}

	@ExceptionHandler(HttpMessageNotReadableException.class)
	ResponseEntity<ErrorBody> unreadable(HttpMessageNotReadableException e) {
		// unknown fields, wrong types, fractions for integers, malformed JSON
		return ResponseEntity.badRequest()
			.body(ErrorBody.of("malformed_request", "The body is not valid JSON for this endpoint, or has unknown or mistyped fields"));
	}

	@ExceptionHandler({ MethodArgumentTypeMismatchException.class, NoResourceFoundException.class })
	ResponseEntity<ErrorBody> notFound(Exception e) {
		return ResponseEntity.status(HttpStatus.NOT_FOUND).body(ErrorBody.of("not_found", "Not found"));
	}

	@ExceptionHandler(HttpRequestMethodNotSupportedException.class)
	ResponseEntity<ErrorBody> method(HttpRequestMethodNotSupportedException e) {
		return ResponseEntity.status(HttpStatus.METHOD_NOT_ALLOWED)
			.body(ErrorBody.of("method_not_allowed", "Method not allowed"));
	}

	@ExceptionHandler(HttpMediaTypeNotSupportedException.class)
	ResponseEntity<ErrorBody> mediaType(HttpMediaTypeNotSupportedException e) {
		return ResponseEntity.status(HttpStatus.UNSUPPORTED_MEDIA_TYPE)
			.body(ErrorBody.of("unsupported_media_type", "Use Content-Type: application/json"));
	}

	@ExceptionHandler(Exception.class)
	ResponseEntity<ErrorBody> unexpected(Exception e) {
		log.error("unhandled error", e);
		return ResponseEntity.status(HttpStatus.INTERNAL_SERVER_ERROR)
			.body(ErrorBody.of("internal_error", "Unexpected error"));
	}

	private static Long currentUserId() {
		Authentication a = SecurityContextHolder.getContext().getAuthentication();
		return a != null && a.getPrincipal() instanceof AuthUser user ? user.id() : null;
	}

}

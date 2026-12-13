package dev.payproof.common;

import java.util.List;

import com.fasterxml.jackson.annotation.JsonInclude;

@JsonInclude(JsonInclude.Include.NON_NULL)
public record ErrorBody(String error, String message, List<String> fields, Object transfer) {

	public static ErrorBody of(String error, String message) {
		return new ErrorBody(error, message, null, null);
	}

}

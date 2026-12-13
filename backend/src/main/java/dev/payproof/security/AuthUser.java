package dev.payproof.security;

/** The authenticated caller. Always taken from the token, never from the request body. */
public record AuthUser(long id, String username, String displayName) {
}

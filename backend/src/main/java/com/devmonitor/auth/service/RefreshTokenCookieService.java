package com.devmonitor.auth.service;

import com.devmonitor.common.security.RefreshTokenProperties;
import org.springframework.http.ResponseCookie;
import org.springframework.stereotype.Service;

import java.time.Duration;
import java.time.Instant;

@Service
public class RefreshTokenCookieService {

    public static final String COOKIE_NAME = "devmonitor_refresh";

    private static final String COOKIE_PATH = "/api/v1/auth";
    private static final String SAME_SITE = "Strict";

    private final RefreshTokenProperties properties;

    public RefreshTokenCookieService(
            RefreshTokenProperties properties
    ) {
        this.properties = properties;
    }

    public ResponseCookie createCookie(
            RefreshTokenService.IssuedToken token
    ) {
        return createCookie(token, Instant.now());
    }

    ResponseCookie createCookie(
            RefreshTokenService.IssuedToken token,
            Instant now
    ) {
        long remainingSeconds = Duration.between(
                now,
                token.expiresAt()
        ).getSeconds();

        if (remainingSeconds <= 0) {
            return clearCookie();
        }

        return buildCookie(
                token.value(),
                remainingSeconds
        );
    }

    public ResponseCookie clearCookie() {
        return buildCookie("", 0);
    }

    private ResponseCookie buildCookie(
            String value,
            long maxAge
    ) {
        return ResponseCookie.from(COOKIE_NAME, value)
                .httpOnly(true)
                .secure(properties.cookieSecure())
                .sameSite(SAME_SITE)
                .path(COOKIE_PATH)
                .maxAge(maxAge)
                .build();
    }
}
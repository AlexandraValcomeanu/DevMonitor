package com.devmonitor.auth.service;

import com.devmonitor.common.security.RefreshTokenProperties;
import com.devmonitor.user.enums.UserRole;
import org.junit.jupiter.api.Test;
import org.springframework.http.ResponseCookie;

import java.time.Duration;
import java.time.Instant;

import static org.assertj.core.api.Assertions.assertThat;

class RefreshTokenCookieServiceTest {

    private static final Instant NOW =
            Instant.parse("2026-01-01T10:00:00Z");

    private final RefreshTokenCookieService cookieService =
            new RefreshTokenCookieService(
                    new RefreshTokenProperties(
                            Duration.ofDays(7),
                            true
                    )
            );

    @Test
    void shouldCreateSecureRefreshTokenCookie() {

        var token = new RefreshTokenService.IssuedToken(
                "test-refresh-token",
                1L,
                UserRole.VIEWER,
                NOW.plus(Duration.ofDays(7))
        );

        ResponseCookie cookie = cookieService.createCookie(
                token,
                NOW
        );

        assertThat(cookie.getName())
                .isEqualTo("devmonitor_refresh");

        assertThat(cookie.getValue())
                .isEqualTo("test-refresh-token");

        assertThat(cookie.isHttpOnly()).isTrue();
        assertThat(cookie.isSecure()).isTrue();

        assertThat(cookie.getSameSite())
                .isEqualTo("Strict");

        assertThat(cookie.getPath())
                .isEqualTo("/api/v1/auth");

        assertThat(cookie.getMaxAge())
                .isEqualTo(Duration.ofDays(7));
    }

    @Test
    void shouldPreserveRemainingTokenLifetime() {

        var token = new RefreshTokenService.IssuedToken(
                "rotated-refresh-token",
                1L,
                UserRole.VIEWER,
                NOW.plus(Duration.ofDays(7))
        );

        Instant threeDaysLater = NOW.plus(Duration.ofDays(3));

        ResponseCookie cookie = cookieService.createCookie(
                token,
                threeDaysLater
        );

        assertThat(cookie.getMaxAge())
                .isEqualTo(Duration.ofDays(4));
    }

    @Test
    void shouldClearRefreshTokenCookie() {

        ResponseCookie cookie = cookieService.clearCookie();

        assertThat(cookie.getName())
                .isEqualTo("devmonitor_refresh");

        assertThat(cookie.getValue()).isEmpty();
        assertThat(cookie.getMaxAge()).isEqualTo(Duration.ZERO);
        assertThat(cookie.isHttpOnly()).isTrue();
        assertThat(cookie.isSecure()).isTrue();

        assertThat(cookie.getPath())
                .isEqualTo("/api/v1/auth");
    }

    @Test
    void shouldClearExpiredRefreshTokenCookie() {

        var token = new RefreshTokenService.IssuedToken(
                "expired-refresh-token",
                1L,
                UserRole.VIEWER,
                NOW.minusSeconds(60)
        );

        ResponseCookie cookie = cookieService.createCookie(
                token,
                NOW
        );

        assertThat(cookie.getValue()).isEmpty();

        assertThat(cookie.getMaxAge())
                .isEqualTo(Duration.ZERO);
    }

    @Test
    void shouldSupportLocalHttpDevelopment() {

        var localCookieService = new RefreshTokenCookieService(
                new RefreshTokenProperties(
                        Duration.ofDays(7),
                        false
                )
        );

        var token = new RefreshTokenService.IssuedToken(
                "local-refresh-token",
                1L,
                UserRole.VIEWER,
                NOW.plus(Duration.ofDays(7))
        );

        ResponseCookie cookie = localCookieService.createCookie(
                token,
                NOW
        );

        assertThat(cookie.isSecure()).isFalse();
        assertThat(cookie.isHttpOnly()).isTrue();

        assertThat(cookie.getSameSite())
                .isEqualTo("Strict");
    }
}
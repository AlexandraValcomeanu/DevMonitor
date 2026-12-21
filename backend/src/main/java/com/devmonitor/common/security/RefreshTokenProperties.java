package com.devmonitor.common.security;

import org.springframework.boot.context.properties.ConfigurationProperties;

import java.time.Duration;

@ConfigurationProperties(prefix = "app.refresh-token")
public record RefreshTokenProperties(
        Duration expiration,
        boolean cookieSecure
) {

    public RefreshTokenProperties {
        if (expiration == null || expiration.isZero()
                || expiration.isNegative()) {
            throw new IllegalArgumentException(
                    "Refresh token expiration must be positive"
            );
        }
    }
}
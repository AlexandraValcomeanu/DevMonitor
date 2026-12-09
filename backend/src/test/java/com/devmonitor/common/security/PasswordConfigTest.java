package com.devmonitor.common.security;

import org.junit.jupiter.api.Test;
import org.springframework.security.crypto.password.PasswordEncoder;

import static org.assertj.core.api.Assertions.assertThat;

class PasswordConfigTest {

    private final PasswordEncoder passwordEncoder =
            new PasswordConfig().passwordEncoder();

    @Test
    void shouldHashPassword() {
        String password = "TestPassword123!";

        String encodedPassword = passwordEncoder.encode(password);

        assertThat(encodedPassword)
                .isNotBlank()
                .isNotEqualTo(password);

        assertThat(passwordEncoder.matches(password, encodedPassword))
                .isTrue();
    }

    @Test
    void shouldRejectIncorrectPassword() {
        String encodedPassword =
                passwordEncoder.encode("TestPassword123!");

        assertThat(passwordEncoder.matches("WrongPassword", encodedPassword))
                .isFalse();
    }

    @Test
    void shouldGenerateDifferentHashesForSamePassword() {
        String password = "TestPassword123!";

        String firstHash = passwordEncoder.encode(password);
        String secondHash = passwordEncoder.encode(password);

        assertThat(firstHash).isNotEqualTo(secondHash);
    }
}
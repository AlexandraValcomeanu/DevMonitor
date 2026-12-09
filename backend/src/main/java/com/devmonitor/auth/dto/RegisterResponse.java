package com.devmonitor.auth.dto;

import com.devmonitor.user.enums.UserRole;

import java.time.Instant;

public record RegisterResponse(

        Long id,
        String fullName,
        String email,
        UserRole role,
        Instant createdAt

) {
}
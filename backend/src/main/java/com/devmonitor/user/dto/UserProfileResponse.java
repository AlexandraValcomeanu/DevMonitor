package com.devmonitor.user.dto;

import com.devmonitor.user.enums.UserRole;

import java.time.Instant;

public record UserProfileResponse(

        Long id,
        String fullName,
        String email,
        UserRole role,
        Instant createdAt

) {
}
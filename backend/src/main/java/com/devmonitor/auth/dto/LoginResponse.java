package com.devmonitor.auth.dto;

public record LoginResponse(

        String accessToken,
        String tokenType,
        long expiresIn

) {

    @Override
    public String toString() {
        return "LoginResponse[accessToken=REDACTED]";
    }
}
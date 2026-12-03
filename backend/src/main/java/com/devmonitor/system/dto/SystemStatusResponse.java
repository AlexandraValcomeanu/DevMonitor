package com.devmonitor.system.dto;

public record SystemStatusResponse(
        String application,
        String status
) {
}
package com.devmonitor.system.controller;

import com.devmonitor.system.dto.SystemStatusResponse;
import org.springframework.web.bind.annotation.GetMapping;
import org.springframework.web.bind.annotation.RequestMapping;
import org.springframework.web.bind.annotation.RestController;

@RestController
@RequestMapping("/api/v1/system")
public class SystemController {

    @GetMapping("/status")
    public SystemStatusResponse getStatus() {
        return new SystemStatusResponse(
                "DevMonitor",
                "RUNNING"
        );
    }
}
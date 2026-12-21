package com.devmonitor.auth.controller;

import com.devmonitor.auth.dto.LoginRequest;
import com.devmonitor.auth.dto.LoginResponse;
import com.devmonitor.auth.service.AuthenticationService;
import com.devmonitor.auth.service.RefreshTokenCookieService;
import jakarta.validation.Valid;
import org.springframework.http.CacheControl;
import org.springframework.http.HttpHeaders;
import org.springframework.http.HttpStatus;
import org.springframework.http.ProblemDetail;
import org.springframework.http.ResponseEntity;
import org.springframework.web.bind.annotation.CookieValue;
import org.springframework.web.bind.annotation.PostMapping;
import org.springframework.web.bind.annotation.RequestBody;
import org.springframework.web.bind.annotation.RequestMapping;
import org.springframework.web.bind.annotation.RestController;

@RestController
@RequestMapping("/api/v1/auth")
public class LoginController {

    private final AuthenticationService authenticationService;
    private final RefreshTokenCookieService cookieService;

    public LoginController(
            AuthenticationService authenticationService,
            RefreshTokenCookieService cookieService
    ) {
        this.authenticationService = authenticationService;
        this.cookieService = cookieService;
    }

    @PostMapping("/login")
    public ResponseEntity<LoginResponse> login(
            @Valid @RequestBody LoginRequest request
    ) {
        return sessionResponse(authenticationService.login(request));
    }

    @PostMapping("/refresh")
    public ResponseEntity<?> refresh(
            @CookieValue(name = RefreshTokenCookieService.COOKIE_NAME, required = false)
            String refreshToken
    ) {
        var session = authenticationService.refresh(refreshToken);
        if (session.isEmpty()) {
            return ResponseEntity.status(HttpStatus.UNAUTHORIZED)
                    .cacheControl(CacheControl.noStore())
                    .header(HttpHeaders.SET_COOKIE, cookieService.clearCookie().toString())
                    .body(ProblemDetail.forStatusAndDetail(
                            HttpStatus.UNAUTHORIZED, "A valid refresh token is required."
                    ));
        }
        return sessionResponse(session.get());
    }

    @PostMapping("/logout")
    public ResponseEntity<Void> logout(
            @CookieValue(name = RefreshTokenCookieService.COOKIE_NAME, required = false)
            String refreshToken
    ) {
        authenticationService.logout(refreshToken);

        return ResponseEntity.noContent()
                .cacheControl(CacheControl.noStore())
                .header(HttpHeaders.SET_COOKIE, cookieService.clearCookie().toString())
                .build();
    }

    private ResponseEntity<LoginResponse> sessionResponse(
            AuthenticationService.SessionTokens tokens
    ) {
        var cookie = cookieService.createCookie(tokens.refreshToken());

        return ResponseEntity.ok()
                .cacheControl(CacheControl.noStore())
                .header(HttpHeaders.SET_COOKIE, cookie.toString())
                .body(tokens.response());
    }
}
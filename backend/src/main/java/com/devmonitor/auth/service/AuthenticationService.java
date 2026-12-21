package com.devmonitor.auth.service;

import com.devmonitor.auth.dto.LoginRequest;
import com.devmonitor.auth.dto.LoginResponse;
import com.devmonitor.common.security.CustomUserPrincipal;
import com.devmonitor.common.security.JwtProperties;
import org.springframework.security.authentication.AuthenticationManager;
import org.springframework.security.authentication.BadCredentialsException;
import org.springframework.security.authentication.UsernamePasswordAuthenticationToken;
import org.springframework.security.core.Authentication;
import org.springframework.security.oauth2.jwt.Jwt;
import org.springframework.stereotype.Service;
import org.springframework.transaction.annotation.Transactional;

import java.nio.charset.StandardCharsets;
import java.util.Optional;

@Service
public class AuthenticationService {

    private final AuthenticationManager authenticationManager;
    private final JwtService jwtService;
    private final JwtProperties jwtProperties;
    private final RefreshTokenService refreshTokenService;

    public AuthenticationService(
            AuthenticationManager authenticationManager,
            JwtService jwtService,
            JwtProperties jwtProperties,
            RefreshTokenService refreshTokenService
    ) {
        this.authenticationManager = authenticationManager;
        this.jwtService = jwtService;
        this.jwtProperties = jwtProperties;
        this.refreshTokenService = refreshTokenService;
    }

    @Transactional
    public SessionTokens login(LoginRequest request) {

        if (request.password().getBytes(StandardCharsets.UTF_8).length > 72) {
            throw new BadCredentialsException("Invalid credentials");
        }

        Authentication authentication = authenticationManager.authenticate(
                UsernamePasswordAuthenticationToken.unauthenticated(
                        request.email(),
                        request.password()
                )
        );

        CustomUserPrincipal principal =
                (CustomUserPrincipal) authentication.getPrincipal();

        return createSessionTokens(refreshTokenService.issue(principal.getId()));
    }

    @Transactional
    public Optional<SessionTokens> refresh(String rawToken) {
        // A rejected replay may revoke the current token in the family. Let that change commit.
        return refreshTokenService.rotate(rawToken).map(this::createSessionTokens);
    }

    public void logout(String rawToken) {
        refreshTokenService.revoke(rawToken);
    }

    public record SessionTokens(
            LoginResponse response,
            RefreshTokenService.IssuedToken refreshToken
    ) {
        @Override
        public String toString() {
            return "SessionTokens[REDACTED]";
        }
    }

    private SessionTokens createSessionTokens(
            RefreshTokenService.IssuedToken refreshToken
    ) {
        Jwt accessToken = jwtService.generateAccessToken(
                refreshToken.userId(),
                refreshToken.role()
        );

        LoginResponse response = new LoginResponse(
                accessToken.getTokenValue(),
                "Bearer",
                jwtProperties.accessTokenExpiration().toSeconds()
        );

        return new SessionTokens(response, refreshToken);
    }
}
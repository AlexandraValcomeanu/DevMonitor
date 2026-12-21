package com.devmonitor.auth.service;

import com.devmonitor.auth.entity.RefreshToken;
import com.devmonitor.auth.repository.RefreshTokenRepository;
import com.devmonitor.common.security.RefreshTokenProperties;
import com.devmonitor.user.entity.User;
import com.devmonitor.user.enums.UserRole;
import com.devmonitor.user.repository.UserRepository;
import org.springframework.security.authentication.BadCredentialsException;
import org.springframework.stereotype.Service;
import org.springframework.transaction.annotation.Transactional;

import java.nio.charset.StandardCharsets;
import java.security.MessageDigest;
import java.security.NoSuchAlgorithmException;
import java.security.SecureRandom;
import java.time.Instant;
import java.time.temporal.ChronoUnit;
import java.util.Base64;
import java.util.HexFormat;
import java.util.Optional;
import java.util.UUID;

@Service
public class RefreshTokenService {

    private static final int TOKEN_BYTES = 32;

    private final SecureRandom secureRandom = new SecureRandom();

    private final RefreshTokenRepository refreshTokenRepository;
    private final UserRepository userRepository;
    private final RefreshTokenProperties properties;

    public RefreshTokenService(
            RefreshTokenRepository refreshTokenRepository,
            UserRepository userRepository,
            RefreshTokenProperties properties
    ) {
        this.refreshTokenRepository = refreshTokenRepository;
        this.userRepository = userRepository;
        this.properties = properties;
    }

    @Transactional
    public IssuedToken issue(Long userId) {

        User user = userRepository.findById(userId)
                .filter(User::isEnabled)
                .orElseThrow(() ->
                        new BadCredentialsException("Invalid credentials")
                );

        Instant now = Instant.now().truncatedTo(ChronoUnit.MICROS);

        return createToken(
                user,
                UUID.randomUUID(),
                now,
                now.plus(properties.expiration())
        );
    }

    @Transactional
    public Optional<IssuedToken> rotate(String rawToken) {

        Optional<RefreshToken> result = findAndLockToken(rawToken);

        if (result.isEmpty()) {
            return Optional.empty();
        }

        RefreshToken currentToken = result.get();

        Instant now = Instant.now().truncatedTo(ChronoUnit.MICROS);

        if (currentToken.isUsed()) {
            revokeFamily(currentToken.getFamilyId(), now);
            return Optional.empty();
        }

        if (!currentToken.isActive(now)) {
            return Optional.empty();
        }

        User user = currentToken.getUser();

        if (!user.isEnabled()) {
            revokeFamily(currentToken.getFamilyId(), now);
            return Optional.empty();
        }

        currentToken.markAsUsed(now);

        refreshTokenRepository.flush();

        IssuedToken newToken = createToken(
                user,
                currentToken.getFamilyId(),
                now,
                currentToken.getExpiresAt()
        );

        return Optional.of(newToken);
    }

    @Transactional
    public void revoke(String rawToken) {

        findAndLockToken(rawToken)
                .ifPresent(token ->
                        revokeFamily(
                                token.getFamilyId(),
                                Instant.now()
                        )
                );
    }

    private Optional<RefreshToken> findAndLockToken(String rawToken) {

        if (rawToken == null || rawToken.isBlank()) {
            return Optional.empty();
        }

        String tokenHash = hashToken(rawToken);

        return refreshTokenRepository.findOwnerForUpdate(tokenHash)
                .flatMap(user ->
                        refreshTokenRepository.findByTokenHash(tokenHash)
                );
    }

    private IssuedToken createToken(
            User user,
            UUID familyId,
            Instant createdAt,
            Instant expiresAt
    ) {
        String rawToken = generateToken();

        RefreshToken refreshToken = new RefreshToken(
                user,
                hashToken(rawToken),
                familyId,
                createdAt,
                expiresAt
        );

        refreshTokenRepository.save(refreshToken);

        return new IssuedToken(
                rawToken,
                user.getId(),
                user.getRole(),
                expiresAt
        );
    }

    private void revokeFamily(UUID familyId, Instant now) {

        refreshTokenRepository
                .findByFamilyIdAndUsedAtIsNullAndRevokedAtIsNull(familyId)
                .ifPresent(token -> token.revoke(now));
    }

    private String generateToken() {

        byte[] randomBytes = new byte[TOKEN_BYTES];

        secureRandom.nextBytes(randomBytes);

        return Base64.getUrlEncoder()
                .withoutPadding()
                .encodeToString(randomBytes);
    }

    private String hashToken(String rawToken) {

        try {
            MessageDigest digest = MessageDigest.getInstance("SHA-256");

            byte[] hash = digest.digest(
                    rawToken.getBytes(StandardCharsets.UTF_8)
            );

            return HexFormat.of().formatHex(hash);

        } catch (NoSuchAlgorithmException exception) {
            throw new IllegalStateException(
                    "SHA-256 is unavailable",
                    exception
            );
        }
    }

    public record IssuedToken(
            String value,
            Long userId,
            UserRole role,
            Instant expiresAt
    ) {

        @Override
        public String toString() {
            return "IssuedToken[value=REDACTED]";
        }
    }
}
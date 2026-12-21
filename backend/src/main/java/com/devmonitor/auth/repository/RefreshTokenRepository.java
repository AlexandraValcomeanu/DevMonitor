package com.devmonitor.auth.repository;

import com.devmonitor.auth.entity.RefreshToken;
import com.devmonitor.user.entity.User;
import jakarta.persistence.LockModeType;
import org.springframework.data.jpa.repository.JpaRepository;
import org.springframework.data.jpa.repository.Lock;
import org.springframework.data.jpa.repository.Query;
import org.springframework.data.repository.query.Param;

import java.util.Optional;
import java.util.UUID;

public interface RefreshTokenRepository
        extends JpaRepository<RefreshToken, Long> {

    Optional<RefreshToken> findByTokenHash(String tokenHash);

    Optional<RefreshToken> findByFamilyIdAndUsedAtIsNullAndRevokedAtIsNull(
            UUID familyId
    );

    @Lock(LockModeType.PESSIMISTIC_WRITE)
    @Query("""
            SELECT u
            FROM User u
            WHERE u.id = (
                SELECT t.user.id
                FROM RefreshToken t
                WHERE t.tokenHash = :tokenHash
            )
            """)
    Optional<User> findOwnerForUpdate(
            @Param("tokenHash") String tokenHash
    );
}
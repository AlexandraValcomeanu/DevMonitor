package com.devmonitor.user.service;

import com.devmonitor.user.dto.UserProfileResponse;
import com.devmonitor.user.repository.UserRepository;
import org.springframework.stereotype.Service;
import org.springframework.transaction.annotation.Transactional;

import java.util.Optional;

@Service
public class UserProfileService {

    private final UserRepository userRepository;

    public UserProfileService(UserRepository userRepository) {
        this.userRepository = userRepository;
    }

    @Transactional(readOnly = true)
    public Optional<UserProfileResponse> findActiveProfile(
            String subject
    ) {
        try {
            Long userId = Long.valueOf(subject);

            return userRepository.findByIdAndEnabledTrue(userId);

        } catch (NumberFormatException exception) {
            return Optional.empty();
        }
    }
}
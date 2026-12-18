package com.devmonitor.common.security;

import com.devmonitor.user.entity.User;
import com.devmonitor.user.enums.UserRole;
import org.springframework.security.core.authority.SimpleGrantedAuthority;

import java.util.List;

public class CustomUserPrincipal
        extends org.springframework.security.core.userdetails.User {

    private final Long id;
    private final UserRole role;

    public CustomUserPrincipal(User user) {
        super(
                user.getEmail(),
                user.getPasswordHash(),
                user.isEnabled(),
                true,
                true,
                true,
                List.of(new SimpleGrantedAuthority(
                        "ROLE_" + user.getRole().name()
                ))
        );

        this.id = user.getId();
        this.role = user.getRole();
    }

    public Long getId() {
        return id;
    }

    public UserRole getRole() {
        return role;
    }
}
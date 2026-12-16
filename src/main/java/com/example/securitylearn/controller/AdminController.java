package com.example.securitylearn.controller;

import com.example.securitylearn.model.Role;
import com.example.securitylearn.model.User;
import com.example.securitylearn.repository.RoleRepository;
import com.example.securitylearn.repository.UserRepository;
import lombok.RequiredArgsConstructor;
import org.springframework.security.access.prepost.PreAuthorize;
import org.springframework.web.bind.annotation.GetMapping;
import org.springframework.web.bind.annotation.RequestMapping;
import org.springframework.web.bind.annotation.RestController;

import java.util.List;
import java.util.Map;

/**
 * ADMIN-only endpoints.
 *
 * <p>Authorization is enforced by {@code @PreAuthorize("hasRole('ADMIN')")}.
 * Spring Security checks the authenticated user's authorities from the SecurityContext.
 * A valid non-admin JWT will be authenticated (401 passes) but forbidden here (403).
 */
@RestController
@RequestMapping("/api/admin")
@RequiredArgsConstructor
public class AdminController {

    private final UserRepository userRepository;
    private final RoleRepository roleRepository;

    @GetMapping("/hello")
    @PreAuthorize("hasRole('ADMIN')")
    public Map<String, String> hello() {
        return Map.of("message", "Hello ADMIN! You can see this because you have ROLE_ADMIN.");
    }

    @GetMapping("/users")
    @PreAuthorize("hasRole('ADMIN')")
    public List<Map<String, Object>> users() {
        // Production note: avoid returning sensitive fields (password hashes, secrets).
        return userRepository.findAll().stream()
                .map(this::toSafeView)
                .toList();
    }

    /** Maps a user to a safe response (never exposes password hash). */
    private Map<String, Object> toSafeView(User user) {
        String roleName = roleRepository.findById(user.getRoleId())
                .map(Role::getName)
                .orElse("UNKNOWN"); // Fail safe: unknown role shown explicitly, not an exception.
        return Map.of(
                "username", user.getUsername(),
                "enabled", user.isEnabled(),
                "role", roleName);
    }
}

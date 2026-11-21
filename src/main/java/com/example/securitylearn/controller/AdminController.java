package com.example.securitylearn.controller;

import com.example.securitylearn.model.Role;
import com.example.securitylearn.model.User;
import com.example.securitylearn.repository.RoleRepository;
import com.example.securitylearn.repository.UserRepository;
import lombok.RequiredArgsConstructor;
import org.springframework.beans.factory.annotation.Autowired;
import org.springframework.security.access.prepost.PreAuthorize;
import org.springframework.web.bind.annotation.GetMapping;
import org.springframework.web.bind.annotation.RequestMapping;
import org.springframework.web.bind.annotation.RestController;

import java.util.List;
import java.util.Map;
import java.util.Optional;

/**
 * ADMIN-only endpoints.
 *
 * @PreAuthorize("hasRole('ADMIN')") is evaluated AFTER authentication:
 * it checks the authorities in the SecurityContext. Try it with the "user"
 * token and you will get a 403.
 */
@RestController
@RequestMapping("/api/admin")
@RequiredArgsConstructor
public class AdminController {

    private final UserRepository userRepository;

    @Autowired
    private final RoleRepository roleRepository;


    @GetMapping("/hello")
    @PreAuthorize("hasRole('ADMIN')")
    public Map<String, String> hello() {
        return Map.of("message", "Hello ADMIN! You can see this because you have ROLE_ADMIN.");
    }

    @GetMapping("/users")
    @PreAuthorize("hasRole('ADMIN')")
    public List<Map<String, Object>> users() {
        return userRepository.findAll().stream()
                .map(this::toView)
                .toList();
    }

    private Map<String, Object> toView(User user) {
        String roleName;
        Optional<Role> role = roleRepository.findById(user.getRoleId());
        roleName = role.get().getName();
        return Map.of(
                "username", user.getUsername(),
                "enabled", user.isEnabled(),
                "roles", roleName);
    }
}
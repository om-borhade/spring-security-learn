package com.example.securitylearn.controller;

import org.springframework.security.core.Authentication;
import org.springframework.security.core.GrantedAuthority;
import org.springframework.web.bind.annotation.GetMapping;
import org.springframework.web.bind.annotation.RequestMapping;
import org.springframework.web.bind.annotation.RestController;

import java.util.List;
import java.util.Map;

/**
 * Endpoint for ANY authenticated user (no special role required).
 * Works with a JWT (Authorization: Bearer ...), form login, basic auth
 * or OAuth2 login.
 */
@RestController
@RequestMapping("/api/user")
public class UserController {

    /**
     * Reads the current user out of the SecurityContext via Authentication.
     * The JwtAuthFilter populated that context for JWT requests; form/basic
     * and OAuth2 logins populate it too.
     */
    @GetMapping("/me")
    public Map<String, Object> me(Authentication authentication) {
        List<String> roles = authentication.getAuthorities().stream()
                .map(GrantedAuthority::getAuthority)
                .toList();

        return Map.of(
                "username", authentication.getName(),
                "roles", roles,
                "authenticated", authentication.isAuthenticated());
    }

    /** Same result, but also shows the raw Authentication object details. */
    @GetMapping("/me/authentication")
    public Map<String, Object> meDetails(Authentication authentication) {
        return Map.of(
                "authenticated", authentication.isAuthenticated(),
                "name", authentication.getName(),
                "authorities", authentication.getAuthorities());
    }
}
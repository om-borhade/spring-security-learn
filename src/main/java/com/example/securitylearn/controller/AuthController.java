package com.example.securitylearn.controller;

import com.example.securitylearn.dto.LoginRequest;
import com.example.securitylearn.dto.LoginResponse;
import com.example.securitylearn.security.JwtService;
import jakarta.validation.Valid;
import lombok.RequiredArgsConstructor;
import org.springframework.security.authentication.AuthenticationManager;
import org.springframework.security.authentication.UsernamePasswordAuthenticationToken;
import org.springframework.security.core.Authentication;
import org.springframework.security.core.GrantedAuthority;
import org.springframework.web.bind.annotation.PostMapping;
import org.springframework.web.bind.annotation.RequestBody;
import org.springframework.web.bind.annotation.RequestMapping;
import org.springframework.web.bind.annotation.RestController;

import java.util.List;
import java.util.Objects;

/**
 * Login endpoint. You POST a username + password and receive a JWT.
 *
 * Flow:
 *   1. AuthenticationManager checks the credentials against the
 *      UserDetailsService and the PasswordEncoder.
 *   2. On success we mint a signed JWT containing the username + roles.
 *   3. Use the token on later requests:  Authorization: Bearer <token>
 */
@RestController
@RequestMapping("/api/auth")
@RequiredArgsConstructor
public class AuthController {

    private final AuthenticationManager authenticationManager;
    private final JwtService jwtService;

    @PostMapping("/login")
    public LoginResponse login(@Valid @RequestBody LoginRequest request) {
        // Throws BadCredentialsException when the username/password is wrong
        Authentication authentication = authenticationManager.authenticate(
                new UsernamePasswordAuthenticationToken(request.getUsername(), request.getPassword()));

        List<String> roles = toRoles(authentication);
        String token = jwtService.generateToken(authentication.getName(), roles);

        return new LoginResponse(token, authentication.getName(), roles);
    }

    /**
     * Spring Security 7 adds an authority like FACTOR_PASSWORD to the
     * Authentication result to mark which authentication factor was
     * satisfied (part of its built-in multi-factor support). We strip
     * those "FACTOR_*" entries so the JWT only carries real roles.
     */
    private static List<String> toRoles(Authentication authentication) {
        return authentication.getAuthorities().stream()
                .map(GrantedAuthority::getAuthority)
                .filter(authority -> !authority.startsWith("FACTOR_"))
                .toList();
    }
}
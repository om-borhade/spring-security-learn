package com.example.securitylearn.controller;

import com.example.securitylearn.dto.LoginRequest;
import com.example.securitylearn.dto.LoginResponse;
import com.example.securitylearn.security.JwtService;
import jakarta.servlet.http.HttpServletRequest;
import jakarta.validation.Valid;
import lombok.RequiredArgsConstructor;
import org.slf4j.Logger;
import org.slf4j.LoggerFactory;
import org.springframework.security.authentication.AuthenticationManager;
import org.springframework.security.authentication.UsernamePasswordAuthenticationToken;
import org.springframework.security.core.Authentication;
import org.springframework.security.core.GrantedAuthority;
import org.springframework.web.bind.annotation.PostMapping;
import org.springframework.web.bind.annotation.RequestBody;
import org.springframework.web.bind.annotation.RequestMapping;
import org.springframework.web.bind.annotation.RestController;

import java.time.Instant;
import java.util.List;

/**
 * Authentication API.
 *
 * <p>Endpoint: {@code POST /api/auth/login}
 * <p>Flow:
 * <ol>
 *   <li>Client sends JSON credentials: {@code {"username":"...","password":"..."}}.</li>
 *   <li>{@link AuthenticationManager} delegates to UserDetailsService + PasswordEncoder.</li>
 *   <li>On success we issue a signed JWT containing subject (username) and roles.</li>
 *   <li>Client stores the token and sends it as {@code Authorization: Bearer <token>}.</li>
 * </ol>
 *
 * <p>Security notes:
 * <ul>
 *   <li>Never log passwords or tokens.</li>
 *   <li>Return generic error messages for bad credentials (no user enumeration).</li>
 *   <li>Use HTTPS in production so credentials/tokens are not exposed in transit.</li>
 * </ul>
 */
@RestController
@RequestMapping("/api/auth")
@RequiredArgsConstructor
public class AuthController {

    private static final Logger log = LoggerFactory.getLogger(AuthController.class);

    private final AuthenticationManager authenticationManager;
    private final JwtService jwtService;

    @PostMapping("/login")
    public LoginResponse login(@Valid @RequestBody LoginRequest request, HttpServletRequest httpRequest) {
        String username = request.getUsername();
        String clientIp = clientIp(httpRequest);

        // Visible server-side "authentication console" log line for login attempts.
        log.info("[AUTH CONSOLE] time={} event=LOGIN_ATTEMPT user='{}' ip='{}'", Instant.now(), username, clientIp);

        // Authenticates credentials. Throws AuthenticationException on failure
        // (handled by GlobalExceptionHandler -> 401 generic response).
        Authentication authentication = authenticationManager.authenticate(
                new UsernamePasswordAuthenticationToken(username, request.getPassword()));

        List<String> roles = toRoles(authentication);
        String token = jwtService.generateToken(authentication.getName(), roles);

        log.info("[AUTH CONSOLE] time={} event=LOGIN_SUCCESS user='{}' roles={} ip='{}'",
                Instant.now(), authentication.getName(), roles, clientIp);

        return new LoginResponse(token, authentication.getName(), roles);
    }

    /**
     * Extracts application roles from the Authentication.
     *
     * <p>Spring Security 7 may add internal authorities such as {@code FACTOR_PASSWORD}
     * during multi-factor authentication flows. We only expose real application roles.
     */
    private static List<String> toRoles(Authentication authentication) {
        return authentication.getAuthorities().stream()
                .map(GrantedAuthority::getAuthority)
                .filter(authority -> authority != null && !authority.startsWith("FACTOR_"))
                .toList();
    }

    /**
     * Best-effort client IP for audit logs.
     *
     * <p>Production note: only trust X-Forwarded-For when your app is behind a trusted
     * proxy/load balancer that sets it. Otherwise clients can spoof this header.
     */
    private static String clientIp(HttpServletRequest request) {
        String forwarded = request.getHeader("X-Forwarded-For");
        if (forwarded != null && !forwarded.isBlank()) {
            // Take the first IP (original client) - trust only behind a known proxy.
            return forwarded.split(",")[0].trim();
        }
        return request.getRemoteAddr();
    }
}

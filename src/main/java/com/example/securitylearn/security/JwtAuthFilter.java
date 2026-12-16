package com.example.securitylearn.security;

import jakarta.servlet.FilterChain;
import jakarta.servlet.ServletException;
import jakarta.servlet.http.HttpServletRequest;
import jakarta.servlet.http.HttpServletResponse;
import lombok.RequiredArgsConstructor;
import org.slf4j.Logger;
import org.slf4j.LoggerFactory;
import org.springframework.security.authentication.UsernamePasswordAuthenticationToken;
import org.springframework.security.core.context.SecurityContextHolder;
import org.springframework.security.core.userdetails.UserDetails;
import org.springframework.security.core.userdetails.UserDetailsService;
import org.springframework.security.core.userdetails.UsernameNotFoundException;
import org.springframework.security.web.authentication.WebAuthenticationDetailsSource;
import org.springframework.stereotype.Component;
import org.springframework.web.filter.OncePerRequestFilter;

import java.io.IOException;

/**
 * JWT authentication filter (runs once per request).
 *
 * <p>This filter is the bridge between "stateless JWT auth" and Spring Security:
 * <pre>
 *   Client request
 *     -> JwtAuthFilter (validates Bearer token, sets SecurityContext)
 *       -> Spring authorization rules
 *         -> Controller
 * </pre>
 *
 * <p>Security behavior:
 * <ul>
 *   <li>If no Bearer token is present, we do nothing and let the request continue
 *       as anonymous (protected endpoints will then return 401).</li>
 *   <li>If a token is present and valid, we build an Authentication and store it in
 *       the SecurityContext for THIS request only (stateless).</li>
 *   <li>If a token is present but invalid/expired, we DO NOT authenticate the request.
 *       We also clear the context to be safe and let the entry point return 401.</li>
 *   <li>We never log the raw token (tokens are credentials).</li>
 * </ul>
 */
@Component
@RequiredArgsConstructor
public class JwtAuthFilter extends OncePerRequestFilter {

    private static final Logger log = LoggerFactory.getLogger(JwtAuthFilter.class);
    private static final String BEARER_PREFIX = "Bearer ";

    private final JwtService jwtService;
    private final UserDetailsService userDetailsService;

    @Override
    protected void doFilterInternal(HttpServletRequest request,
                                    HttpServletResponse response,
                                    FilterChain filterChain) throws ServletException, IOException {

        String header = request.getHeader("Authorization");

        // No JWT present -> continue as anonymous. This is normal for public endpoints/login.
        if (header == null || !header.startsWith(BEARER_PREFIX)) {
            filterChain.doFilter(request, response);
            return;
        }

        String token = header.substring(BEARER_PREFIX.length()).trim();
        if (token.isEmpty()) {
            filterChain.doFilter(request, response);
            return;
        }

        try {
            // Extract username from the verified token. This also validates signature/expiry/issuer.
            String username = jwtService.extractUsername(token);

            // Only authenticate if we don't already have an authentication for this request.
            if (username != null && SecurityContextHolder.getContext().getAuthentication() == null) {
                UserDetails userDetails = userDetailsService.loadUserByUsername(username);

                // Extra safety checks (user still enabled, subject matches).
                if (jwtService.isTokenValid(token, userDetails)) {
                    // Create an authenticated token. Credentials are null because we already
                    // verified the JWT; authorities come from the trusted user record.
                    UsernamePasswordAuthenticationToken authentication =
                            new UsernamePasswordAuthenticationToken(
                                    userDetails, null, userDetails.getAuthorities());
                    authentication.setDetails(new WebAuthenticationDetailsSource().buildDetails(request));

                    // Mark this request as authenticated for the rest of the filter chain.
                    SecurityContextHolder.getContext().setAuthentication(authentication);
                    log.debug("JWT authentication successful for user='{}' uri='{}'", username, request.getRequestURI());
                } else {
                    // Token was syntactically parseable but failed business validation.
                    SecurityContextHolder.clearContext();
                    log.warn("JWT authentication failed validation for user='{}' uri='{}'", username, request.getRequestURI());
                }
            }
        } catch (UsernameNotFoundException e) {
            // Token subject refers to a user that no longer exists.
            SecurityContextHolder.clearContext();
            log.warn("JWT rejected: user not found. uri='{}'", request.getRequestURI());
        } catch (Exception e) {
            // Any parsing/verification error (expired, bad signature, malformed, etc.).
            // Do not leak details to the client; the entry point will return 401.
            SecurityContextHolder.clearContext();
            log.warn("JWT rejected: {} uri='{}'", e.getClass().getSimpleName(), request.getRequestURI());
        }

        filterChain.doFilter(request, response);
    }
}

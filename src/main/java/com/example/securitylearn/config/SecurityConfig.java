package com.example.securitylearn.config;

import com.example.securitylearn.security.JwtAuthFilter;
import lombok.RequiredArgsConstructor;
import org.springframework.context.annotation.Bean;
import org.springframework.context.annotation.Configuration;
import org.springframework.http.HttpMethod;
import org.springframework.security.authentication.AuthenticationManager;
import org.springframework.security.config.Customizer;
import org.springframework.security.config.annotation.authentication.configuration.AuthenticationConfiguration;
import org.springframework.security.config.annotation.method.configuration.EnableMethodSecurity;
import org.springframework.security.config.annotation.web.builders.HttpSecurity;
import org.springframework.security.config.annotation.web.configuration.EnableWebSecurity;
import org.springframework.security.config.annotation.web.configurers.HeadersConfigurer;
import org.springframework.security.config.http.SessionCreationPolicy;
import org.springframework.security.web.SecurityFilterChain;
import org.springframework.security.web.authentication.UsernamePasswordAuthenticationFilter;
import org.springframework.security.web.header.writers.ReferrerPolicyHeaderWriter;
import org.springframework.web.cors.CorsConfiguration;
import org.springframework.web.cors.CorsConfigurationSource;
import org.springframework.web.cors.UrlBasedCorsConfigurationSource;

import java.util.List;

/**
 * Central Spring Security configuration (production-ready baseline).
 *
 * <p>This class defines the SECURITY FILTER CHAIN: every HTTP request passes
 * through Spring Security filters before it reaches a controller. Here we decide:
 * <ul>
 *   <li>which endpoints are public vs. authenticated</li>
 *   <li>how authentication works (JWT bearer token + optional HTTP Basic/OAuth2)</li>
 *   <li>which security headers are sent back to the browser</li>
 *   <li>how auth failures are reported (clean JSON 401/403, no HTML leaks)</li>
 * </ul>
 *
 * <p>Authentication model used by this project:
 * <ol>
 *   <li>Client POSTs credentials to {@code /api/auth/login}.</li>
 *   <li>Server validates credentials and returns a signed JWT.</li>
 *   <li>Client sends {@code Authorization: Bearer <token>} on every API request.</li>
 *   <li>{@link JwtAuthFilter} validates the token and sets the SecurityContext.</li>
 * </ol>
 */
@Configuration
@EnableWebSecurity
@EnableMethodSecurity // Enables @PreAuthorize/@Secured on methods (defense in depth beyond URL rules)
@RequiredArgsConstructor
public class SecurityConfig {

    private final JwtAuthFilter jwtAuthFilter;

    @Bean
    public SecurityFilterChain filterChain(HttpSecurity http) throws Exception {
        http
            // -----------------------------------------------------------------
            // CSRF (Cross-Site Request Forgery)
            // -----------------------------------------------------------------
            // We use stateless JWT bearer tokens sent in the Authorization header,
            // NOT browser cookies. CSRF attacks rely on cookies being auto-sent by
            // the browser, so CSRF protection is not needed for this API style.
            // IMPORTANT: if you switch to cookie/session authentication, RE-ENABLE CSRF.
            .csrf(csrf -> csrf.disable())

            // -----------------------------------------------------------------
            // CORS (Cross-Origin Resource Sharing)
            // -----------------------------------------------------------------
            // Explicit CORS policy so browser frontends can call the API only from
            // trusted origins. See corsConfigurationSource() below.
            .cors(cors -> cors.configurationSource(corsConfigurationSource()))

            // -----------------------------------------------------------------
            // Session management
            // -----------------------------------------------------------------
            // IF_REQUIRED keeps the app stateless for JWT API calls (no JSESSIONID
            // created for them) while still allowing OAuth2 login flows that need a
            // short-lived session during the authorization redirect. For a pure API
            // you would use STATELESS.
            .sessionManagement(session ->
                    session.sessionCreationPolicy(SessionCreationPolicy.IF_REQUIRED))

            // -----------------------------------------------------------------
            // Authorization rules (ORDER MATTERS: first match wins)
            // -----------------------------------------------------------------
            .authorizeHttpRequests(auth -> auth
                    // Static login page / assets must be reachable without authentication.
                    .requestMatchers("/", "/index.html", "/login", "/login.html", "/favicon.ico",
                            "/css/**", "/js/**", "/assets/**", "/webjars/**").permitAll()
                    // Public API and auth endpoints.
                    .requestMatchers("/api/auth/login", "/api/public/**", "/error").permitAll()
                    // OAuth2 login endpoints (used when GitHub OAuth2 is configured).
                    .requestMatchers("/oauth2/**", "/login/oauth2/**").permitAll()
                    // H2 console is a DEV-ONLY tool. In production, do NOT expose it.
                    // We keep it here for the learning/local profile.
                    .requestMatchers("/h2-console/**").permitAll()
                    // Allow CORS preflight requests.
                    .requestMatchers(HttpMethod.OPTIONS, "/**").permitAll()
                    // Everything else requires a valid authentication (JWT / basic / oauth2).
                    .anyRequest().authenticated())

            // -----------------------------------------------------------------
            // Security headers (defense in depth for browser clients)
            // -----------------------------------------------------------------
            .headers(headers -> headers
                    // Prevent MIME-type sniffing (X-Content-Type-Options: nosniff).
                    .contentTypeOptions(Customizer.withDefaults())
                    // Prevent the page from being embedded in frames from other origins
                    // (clickjacking protection). sameOrigin is needed for H2 console.
                    .frameOptions(HeadersConfigurer.FrameOptionsConfig::sameOrigin)
                    // Send a strict referrer policy to avoid leaking URLs/tokens in Referer.
                    .referrerPolicy(referrer -> referrer
                            .policy(ReferrerPolicyHeaderWriter.ReferrerPolicy.STRICT_ORIGIN_WHEN_CROSS_ORIGIN))
                    // Basic Content-Security-Policy for the built-in login page.
                    // 'self' limits scripts/styles to our own origin; inline styles are
                    // allowed for this small demo page only.
                    .contentSecurityPolicy(csp -> csp
                            .policyDirectives("default-src 'self'; style-src 'self' 'unsafe-inline'; script-src 'self' 'unsafe-inline'; img-src 'self' data:; object-src 'none'; base-uri 'self'; frame-ancestors 'self'")))

            // -----------------------------------------------------------------
            // Authentication mechanisms
            // -----------------------------------------------------------------
            // HTTP Basic: useful for quick curl/Postman testing. Keep credentials over HTTPS only.
            .httpBasic(Customizer.withDefaults())
            // OAuth2 login (e.g. GitHub). Optional; works when client-id/secret are configured.
            .oauth2Login(oauth -> oauth.defaultSuccessUrl("/", true))

            // -----------------------------------------------------------------
            // Exception handling: return clean JSON (no framework HTML/error leakage)
            // -----------------------------------------------------------------
            .exceptionHandling(ex -> ex
                    .authenticationEntryPoint((request, response, authException) ->
                            // 401: user is not authenticated (missing/invalid/expired token)
                            ResponseWriter.write(response, 401, "Unauthorized: authentication is required. Please log in."))
                    .accessDeniedHandler((request, response, accessDeniedException) ->
                            // 403: user is authenticated but lacks the required role/authority
                            ResponseWriter.write(response, 403, "Forbidden: you do not have permission to access this resource.")))

            // -----------------------------------------------------------------
            // JWT filter
            // -----------------------------------------------------------------
            // Run our JWT validation BEFORE Spring's username/password authentication filter.
            // If a valid Bearer token is present, the SecurityContext will be populated and
            // downstream filters/controllers will see the request as authenticated.
            .addFilterBefore(jwtAuthFilter, UsernamePasswordAuthenticationFilter.class);

        return http.build();
    }

    /**
     * CORS policy for browser-based clients.
     *
     * <p>Production note: replace allowed origins with your real frontend domain(s).
     * Never use "*" together with credentials. We keep this configurable-friendly by
     * allowing localhost dev origins by default.
     */
    @Bean
    public CorsConfigurationSource corsConfigurationSource() {
        CorsConfiguration config = new CorsConfiguration();
        // Explicit trusted origins (dev defaults). In prod, set your real app origin(s).
        config.setAllowedOriginPatterns(List.of("http://localhost:*", "http://127.0.0.1:*"));
        config.setAllowedMethods(List.of("GET", "POST", "PUT", "PATCH", "DELETE", "OPTIONS"));
        config.setAllowedHeaders(List.of("Authorization", "Content-Type", "Accept", "X-Requested-With"));
        // Expose Authorization header if you ever return refreshed tokens in headers.
        config.setExposedHeaders(List.of("Authorization"));
        // We do not use cookies for JWT auth; keep credentials false unless required.
        config.setAllowCredentials(false);
        config.setMaxAge(3600L); // Cache preflight for 1 hour.

        UrlBasedCorsConfigurationSource source = new UrlBasedCorsConfigurationSource();
        source.registerCorsConfiguration("/**", config);
        return source;
    }

    /**
     * Exposes the AuthenticationManager used by {@code AuthController} to verify
     * username/password credentials during login.
     *
     * <p>Spring wires this with the configured UserDetailsService and PasswordEncoder
     * automatically (DB-backed by default, in-memory when the "memory" profile is active).
     */
    @Bean
    public AuthenticationManager authenticationManager(AuthenticationConfiguration configuration) throws Exception {
        return configuration.getAuthenticationManager();
    }
}

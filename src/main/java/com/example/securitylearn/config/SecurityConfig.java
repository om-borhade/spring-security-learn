package com.example.securitylearn.config;

import com.example.securitylearn.security.JwtAuthFilter;
import lombok.RequiredArgsConstructor;
import org.springframework.context.annotation.Bean;
import org.springframework.context.annotation.Configuration;
import org.springframework.security.authentication.AuthenticationManager;
import org.springframework.security.config.annotation.authentication.configuration.AuthenticationConfiguration;
import org.springframework.security.config.annotation.method.configuration.EnableMethodSecurity;
import org.springframework.security.config.annotation.web.builders.HttpSecurity;
import org.springframework.security.config.annotation.web.configuration.EnableWebSecurity;
import org.springframework.security.config.http.SessionCreationPolicy;
import org.springframework.security.web.SecurityFilterChain;
import org.springframework.security.web.authentication.UsernamePasswordAuthenticationFilter;

/**
 * The heart of Spring Security: the security filter chain.
 *
 * Every request passes through a chain of security filters. This class
 * decides which filters run and which requests are open or protected.
 */
@Configuration
@EnableWebSecurity
@EnableMethodSecurity   // enables @PreAuthorize / @Secured / @RolesAllowed on controller methods
@RequiredArgsConstructor
public class SecurityConfig {

    private final JwtAuthFilter jwtAuthFilter;

    @Bean
    public SecurityFilterChain filterChain(HttpSecurity http) throws Exception {
        http
            // 1) CSRF: disabled because we authenticate with a stateless JWT, not cookies.
            //    (Re-enable it if you switch to cookie/session based login.)
            .csrf(csrf -> csrf.disable())

            // 2) Sessions: STATELESS -> no server-side session, token on every request.
            .sessionManagement(session ->
                    session.sessionCreationPolicy(SessionCreationPolicy.STATELESS))

            // 3) URL rules: rule order matters, first match wins.
            .authorizeHttpRequests(auth -> auth
                    .requestMatchers("/api/auth/login", "/api/public/**", "/error").permitAll()
                    .requestMatchers("/h2-console/**").permitAll()
                    .requestMatchers("/oauth2/**", "/login/**").permitAll()
                    .anyRequest().authenticated())

            // Let the H2 console render inside a frame (dev convenience)
            .headers(headers -> headers.frameOptions(frame -> frame.sameOrigin()))

            // 4) Login methods (all supported here so you can try each one):
            //    a) OAuth2 login with GitHub (needs client-id / secret)
            .oauth2Login(oauth -> oauth.defaultSuccessUrl("/api/user/me", true))
            //    b) Classic form login (default generated login page at /login)
            .formLogin(form -> form.permitAll())
            //    c) HTTP Basic (curl --user admin:admin123 ...)
            .httpBasic(httpBasic -> {})

            // 5) Send clean 401 / 403 JSON instead of Spring's HTML error pages
            .exceptionHandling(ex -> ex
                    .authenticationEntryPoint((request, response, authException) ->
                            ResponseWriter.write(response, 401, "Unauthorized - please login"))
                    .accessDeniedHandler((request, response, accessDeniedException) ->
                            ResponseWriter.write(response, 403, "Forbidden - you do not have the required role")))

            // 6) JWT: run our filter before Spring's username/password filter
            .addFilterBefore(jwtAuthFilter, UsernamePasswordAuthenticationFilter.class);

        return http.build();
    }

    /**
     * Authenticates username + password and returns an Authentication object.
     * Used by AuthController.login(). It picks up the single UserDetailsService
     * bean automatically (DB-backed by default, or the in-memory one in the
     * "memory" profile).
     */
    @Bean
    public AuthenticationManager authenticationManager(AuthenticationConfiguration configuration) throws Exception {
        return configuration.getAuthenticationManager();
    }
}
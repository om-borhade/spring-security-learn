package com.example.securitylearn.config;

import org.springframework.context.annotation.Bean;
import org.springframework.context.annotation.Configuration;
import org.springframework.security.crypto.bcrypt.BCryptPasswordEncoder;
import org.springframework.security.crypto.password.PasswordEncoder;

/**
 * Own configuration class for the PasswordEncoder.
 *
 * It intentionally does NOT live in SecurityConfig: the in-memory
 * UserDetailsService and JwtAuthFilter both need it, which would otherwise
 * create a circular dependency with the security filter chain bean.
 */
@Configuration
public class PasswordConfig {

    /** Hash passwords with BCrypt (the recommended default). */
    @Bean
    public PasswordEncoder passwordEncoder() {
        return new BCryptPasswordEncoder();
    }
}
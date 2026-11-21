package com.example.securitylearn.config;

import org.springframework.context.annotation.Bean;
import org.springframework.context.annotation.Configuration;
import org.springframework.context.annotation.Profile;
import org.springframework.security.core.userdetails.User;
import org.springframework.security.core.userdetails.UserDetailsService;
import org.springframework.security.crypto.password.PasswordEncoder;
import org.springframework.security.provisioning.InMemoryUserDetailsManager;

/**
 * IN-MEMORY users - the simplest Spring Security setup, no database needed.
 *
 * Activate with the "memory" profile:
 *   .\mvnw spring-boot:run -Dspring-boot.run.profiles=memory
 *
 * This and UserDetailsServiceImpl both provide a UserDetailsService, so they
 * are mutually exclusive via the "memory" profile to avoid having two beans.
 */
@Configuration
@Profile("memory")
public class InMemoryUsersConfig {

    @Bean
    public UserDetailsService inMemoryUserDetailsService(PasswordEncoder passwordEncoder) {
        User.UserBuilder builder = User.builder().passwordEncoder(passwordEncoder::encode);

        return new InMemoryUserDetailsManager(
                builder.username("admin").password("admin123").roles("ADMIN", "USER").build(),
                builder.username("user").password("user123").roles("USER").build()
        );
    }
}
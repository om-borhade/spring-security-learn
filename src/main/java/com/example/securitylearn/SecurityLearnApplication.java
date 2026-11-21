package com.example.securitylearn;

import org.springframework.boot.SpringApplication;
import org.springframework.boot.autoconfigure.SpringBootApplication;

/**
 * Entry point of the Spring Security learning project.
 *
 * Everything lives in the packages below:
 *   config      -> security configuration, data seeding
 *   controller  -> REST endpoints (public / authenticated / admin)
 *   dto         -> request/response objects
 *   exception   -> global error handling
 *   model       -> JPA entities (User, Role)
 *   repository  -> Spring Data JPA repositories
 *   security    -> JWT service + filter, UserDetailsService
 */
@SpringBootApplication
public class SecurityLearnApplication {

    public static void main(String[] args) {
        SpringApplication.run(SecurityLearnApplication.class, args);
    }
}
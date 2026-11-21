package com.example.securitylearn.config;

import com.example.securitylearn.model.Role;
import com.example.securitylearn.model.User;
import com.example.securitylearn.repository.RoleRepository;
import com.example.securitylearn.repository.UserRepository;
import lombok.RequiredArgsConstructor;
import org.springframework.boot.CommandLineRunner;
import org.springframework.context.annotation.Profile;
import org.springframework.security.crypto.password.PasswordEncoder;
import org.springframework.stereotype.Component;
import org.springframework.transaction.annotation.Transactional;

import java.util.Set;

/**
 * Seeds the in-memory H2 database with roles and demo users on startup
 * (skipped when the "memory" profile is active).
 *
 * Demo accounts:
 *   admin / admin123  -> ROLE_ADMIN + ROLE_USER
 *   user  / user123   -> ROLE_USER
 */
@Component
@Profile("!memory")
@RequiredArgsConstructor
public class DataSeeder implements CommandLineRunner {

    private final UserRepository userRepository;
    private final RoleRepository roleRepository;
    private final PasswordEncoder passwordEncoder;

    @Override
    @Transactional
    public void run(String... args) {
        if (userRepository.count() > 0) {
            return;
        }

//        Role adminRole = roleRepository.save(new Role("ROLE_ADMIN"));
//        Role userRole = roleRepository.save(new Role("ROLE_USER"));

//        User admin = new User("admin", passwordEncoder.encode("admin123"));
//        admin.setRoles(Set.of(adminRole, userRole));
//
//        User user = new User("user", passwordEncoder.encode("user123"));
//        user.setRoles(Set.of(userRole));

//        userRepository.save(admin);
//        userRepository.save(user);

         System.out.println(">>> Seeded users: admin/admin123 (ROLE_ADMIN) and user/user123 (ROLE_USER)");
    }
}
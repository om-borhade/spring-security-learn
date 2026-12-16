package com.example.securitylearn.security;

import com.example.securitylearn.model.Role;
import com.example.securitylearn.model.User;
import com.example.securitylearn.repository.RoleRepository;
import com.example.securitylearn.repository.UserRepository;
import lombok.RequiredArgsConstructor;
import org.slf4j.Logger;
import org.slf4j.LoggerFactory;
import org.springframework.context.annotation.Profile;
import org.springframework.security.core.authority.SimpleGrantedAuthority;
import org.springframework.security.core.userdetails.UserDetails;
import org.springframework.security.core.userdetails.UserDetailsService;
import org.springframework.security.core.userdetails.UsernameNotFoundException;
import org.springframework.stereotype.Service;
import org.springframework.transaction.annotation.Transactional;

import java.util.List;

/**
 * Database-backed {@link UserDetailsService}.
 *
 * <p>Spring Security calls this during authentication (e.g. login) to load the
 * user's stored password hash and authorities. The {@link org.springframework.security.crypto.password.PasswordEncoder}
 * then compares the raw password from the request with the stored hash.
 *
 * <p>Production notes:
 * <ul>
 *   <li>Passwords MUST be stored as strong hashes (BCrypt) - never plain text.</li>
 *   <li>Do not reveal whether the username or password was wrong in responses
 *       (prevents user enumeration). We log details server-side only.</li>
 *   <li>This bean is disabled in the "memory" profile, where an in-memory
 *       UserDetailsService is used instead.</li>
 * </ul>
 */
@Service
@Profile("!memory")
@RequiredArgsConstructor
public class UserDetailsServiceImpl implements UserDetailsService {

    private static final Logger log = LoggerFactory.getLogger(UserDetailsServiceImpl.class);

    private final UserRepository userRepository;
    private final RoleRepository roleRepository;

    @Override
    @Transactional(readOnly = true)
    public UserDetails loadUserByUsername(String username) throws UsernameNotFoundException {
        // Look up the application user. Message is generic on purpose; the controller
        // must not expose "user exists / does not exist" to clients.
        User user = userRepository.findByUsername(username)
                .orElseThrow(() -> {
                    log.warn("Authentication failed: unknown username='{}'", username);
                    return new UsernameNotFoundException("Invalid username or password");
                });

        // Resolve the user's role safely. A missing role is a data integrity issue;
        // we fail closed (deny access) rather than granting a default privilege.
        Role role = roleRepository.findById(user.getRoleId())
                .orElseThrow(() -> {
                    log.error("Authentication blocked: role id={} not found for username='{}'", user.getRoleId(), username);
                    return new UsernameNotFoundException("Invalid username or password");
                });

        String roleName = role.getName();
        if (roleName == null || roleName.isBlank()) {
            log.error("Authentication blocked: empty role name for username='{}'", username);
            throw new UsernameNotFoundException("Invalid username or password");
        }

        // Spring Security expects authorities; hasRole('ADMIN') checks for 'ROLE_ADMIN'.
        List<SimpleGrantedAuthority> authorities = List.of(new SimpleGrantedAuthority(roleName));

        return org.springframework.security.core.userdetails.User.builder()
                .username(user.getUsername())
                .password(user.getPassword())   // Must already be BCrypt-hashed in DB.
                .authorities(authorities)
                .disabled(!user.isEnabled())    // Disabled users cannot authenticate.
                .accountLocked(false)
                .accountExpired(false)
                .credentialsExpired(false)
                .build();
    }
}

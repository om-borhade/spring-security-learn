package com.example.securitylearn.security;

import com.example.securitylearn.model.Role;
import com.example.securitylearn.model.User;
import com.example.securitylearn.repository.RoleRepository;
import com.example.securitylearn.repository.UserRepository;
import lombok.RequiredArgsConstructor;
import org.springframework.context.annotation.Profile;
import org.springframework.security.core.authority.SimpleGrantedAuthority;
import org.springframework.security.core.userdetails.UserDetails;
import org.springframework.security.core.userdetails.UserDetailsService;
import org.springframework.security.core.userdetails.UsernameNotFoundException;
import org.springframework.stereotype.Service;
import org.springframework.transaction.annotation.Transactional;

import java.util.ArrayList;
import java.util.List;
import java.util.Optional;

/**
 * DB-backed user loading (Spring Security calls this at login time).
 *
 * It converts a database {@link User} into a Spring Security
 * {@link UserDetails} object that carries the user's authorities (roles).
 *
 * Compare with InMemoryUsersConfig (activated with the "memory" profile)
 * to see the same concept done without a database.
 *
 * Disabled in the "memory" profile, where InMemoryUsersConfig takes over -
 * only one UserDetailsService bean may exist at a time.
 */
@Service
@Profile("!memory")
@RequiredArgsConstructor
public class UserDetailsServiceImpl implements UserDetailsService {

    private final UserRepository userRepository;
    private final RoleRepository roleRepository;

    @Override
    @Transactional(readOnly = true)
    public UserDetails loadUserByUsername(String username) throws UsernameNotFoundException {
        User user = userRepository.findByUsername(username)
                .orElseThrow(() -> new UsernameNotFoundException("User not found: " + username));

        // In real apps prefer lazy loading + a @Transactional read; EAGER keeps the example simple.
        String roleName;
        Optional<Role> role = roleRepository.findById(user.getRoleId());
        roleName = role.get().getName();
        List<SimpleGrantedAuthority> authorities = new ArrayList<>();
        authorities.add(new SimpleGrantedAuthority(roleName));


        return org.springframework.security.core.userdetails.User.builder()
                .username(user.getUsername())
                .password(user.getPassword())
                .authorities(authorities)
                .disabled(!user.isEnabled())
                .build();
    }
}
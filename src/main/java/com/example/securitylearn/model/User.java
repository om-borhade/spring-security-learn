package com.example.securitylearn.model;

import jakarta.persistence.*;
import lombok.Getter;
import lombok.NoArgsConstructor;
import lombok.Setter;

import java.util.HashSet;
import java.util.Set;

/**
 * A user stored in the database.
 * The DB-backed user is the "real world" approach:
 * you load users (and their roles) from a table at login time.
 */
@Entity
@Table(name = "users")
@Getter
@Setter
@NoArgsConstructor
public class User {

    @Id
    @GeneratedValue(strategy = GenerationType.IDENTITY)
    private Long id;

    @Column(name = "user_name")
    private String username;

    /** BCrypt-hashed password - never store plain text passwords! */
    @Column(nullable = false,name = "password")
    private String password;

    @Column(nullable = false,name = "enabled")
    private boolean enabled = true;

    @Column(nullable = false,name = "role_id")
    private Long roleId;

    public User(Long id, String username, String password, boolean enabled, Long roleId) {
        this.id = id;
        this.username = username;
        this.password = password;
        this.enabled = enabled;
        this.roleId = roleId;
    }
}
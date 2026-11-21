package com.example.securitylearn.model;

import jakarta.persistence.*;
import lombok.Getter;
import lombok.NoArgsConstructor;
import lombok.Setter;

/**
 * A role / authority, e.g. "ROLE_ADMIN" or "ROLE_USER".
 * The names already carry the "ROLE_" prefix so Spring Security's
 * hasRole("ADMIN") / hasAuthority("ROLE_ADMIN") checks just work.
 */
@Entity
@Table(name = "roles")
@Getter
@Setter
@NoArgsConstructor
public class Role {

    @Id
    @GeneratedValue(strategy = GenerationType.IDENTITY)
    private Long id;

    @Column(nullable = false, unique = true)
    private String name;

    public Role(String name) {
        this.name = name;
    }
}
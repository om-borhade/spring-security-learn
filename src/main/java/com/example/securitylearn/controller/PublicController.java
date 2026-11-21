package com.example.securitylearn.controller;

import org.springframework.web.bind.annotation.GetMapping;
import org.springframework.web.bind.annotation.RequestMapping;
import org.springframework.web.bind.annotation.RestController;

import java.util.Map;

/** Open endpoints - anyone can call these without a login. */
@RestController
@RequestMapping("/api/public")
public class PublicController {

    @GetMapping("/hello")
    public Map<String, String> hello() {
        return Map.of("message", "Hello! This endpoint is PUBLIC - no authentication needed.");
    }

    @GetMapping("/info")
    public Map<String, String> info() {
        return Map.of(
                "project", "spring-security-learn",
                "hint", "Try POST /api/auth/login and then /api/user/me with the token");
    }
}
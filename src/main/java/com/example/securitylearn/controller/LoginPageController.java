package com.example.securitylearn.controller;

import org.springframework.stereotype.Controller;
import org.springframework.web.bind.annotation.GetMapping;

/**
 * Serves the custom login page.
 *
 * <p>We provide our own login UI (static/login.html) instead of Spring's default
 * generated form login. The page authenticates via the JWT API (/api/auth/login).
 */
@Controller
public class LoginPageController {

    @GetMapping("/login")
    public String loginPage() {
        // Forward to the static login page.
        return "forward:/login.html";
    }
}

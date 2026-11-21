package com.example.securitylearn.dto;

import java.util.List;

/** JSON body returned by a successful login: the JWT + basic user info. */
public record LoginResponse(String token, String username, List<String> roles) {
}
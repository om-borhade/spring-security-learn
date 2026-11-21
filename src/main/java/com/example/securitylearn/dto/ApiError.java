package com.example.securitylearn.dto;

import java.time.Instant;

/** Uniform error body returned by the GlobalExceptionHandler. */
public record ApiError(int status, String message, Instant timestamp) {

    public static ApiError of(int status, String message) {
        return new ApiError(status, message, Instant.now());
    }
}
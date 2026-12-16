package com.example.securitylearn.config;

import jakarta.servlet.http.HttpServletResponse;
import org.springframework.http.MediaType;

import java.io.IOException;
import java.nio.charset.StandardCharsets;

/**
 * Writes small JSON error responses for security filter-level failures.
 *
 * <p>Used by SecurityConfig's authenticationEntryPoint (401) and accessDeniedHandler (403).
 * We keep the response minimal and consistent with {@code ApiError} style.
 */
final class ResponseWriter {
    private ResponseWriter() {
    }

    static void write(HttpServletResponse response, int status, String message) throws IOException {
        response.setStatus(status);
        response.setContentType(MediaType.APPLICATION_JSON_VALUE);
        response.setCharacterEncoding(StandardCharsets.UTF_8.name());
        // Prevent browsers/proxies from caching sensitive auth error responses.
        response.setHeader("Cache-Control", "no-store");
        response.setHeader("Pragma", "no-cache");
        response.getWriter().write("{\"status\":" + status + ",\"error\":\"" + escapeJson(message) + "\"}");
    }

    /** Minimal JSON string escaping to avoid broken/malicious JSON output. */
    private static String escapeJson(String value) {
        if (value == null) return "";
        return value.replace("\\", "\\\\").replace("\"", "\\\"").replace("\n", " ").replace("\r", " ");
    }
}

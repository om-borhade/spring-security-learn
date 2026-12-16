package com.example.securitylearn.config;

import org.slf4j.Logger;
import org.slf4j.LoggerFactory;
import org.springframework.context.event.EventListener;
import org.springframework.security.authentication.event.AbstractAuthenticationFailureEvent;
import org.springframework.security.authentication.event.AuthenticationSuccessEvent;
import org.springframework.stereotype.Component;

import java.time.Instant;

/**
 * Authentication audit console logger.
 *
 * <p>This component listens to Spring Security authentication events and writes a clear
 * audit trail to the application console/logs. This is the "authentication console" on
 * the server side: you can watch login successes/failures in real time.
 *
 * <p>Production guidance:
 * <ul>
 *   <li>Forward these logs to a SIEM/log aggregator (ELK, Splunk, CloudWatch, etc.).</li>
 *   <li>Alert on suspicious patterns (many failures, locked accounts, unusual IPs).</li>
 *   <li>NEVER log passwords, tokens, or secrets.</li>
 *   <li>Keep timestamps and usernames for incident response.</li>
 * </ul>
 */
@Component
public class AuthenticationEventsLogger {

    // Dedicated logger name makes it easy to filter auth audit lines in log config.
    private static final Logger audit = LoggerFactory.getLogger("AUTH_AUDIT");

    @EventListener
    public void onSuccess(AuthenticationSuccessEvent event) {
        // Published when AuthenticationManager successfully authenticates credentials.
        String username = event.getAuthentication().getName();
        String authType = event.getAuthentication().getClass().getSimpleName();
        audit.info("[AUTH SUCCESS] time={} user='{}' authType={} message='Authentication successful'",
                Instant.now(), username, authType);
    }

    @EventListener
    public void onFailure(AbstractAuthenticationFailureEvent event) {
        // Published when authentication fails (bad credentials, disabled user, etc.).
        String username = String.valueOf(event.getAuthentication().getName());
        String reason = event.getException().getClass().getSimpleName();
        audit.warn("[AUTH FAILURE] time={} user='{}' reason={} message='Authentication rejected'",
                Instant.now(), username, reason);
        // Intentionally no password/token logging.
    }
}

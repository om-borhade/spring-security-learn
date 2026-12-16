package com.example.securitylearn.security;

import io.jsonwebtoken.Claims;
import io.jsonwebtoken.ExpiredJwtException;
import io.jsonwebtoken.JwtException;
import io.jsonwebtoken.Jwts;
import io.jsonwebtoken.security.Keys;
import org.slf4j.Logger;
import org.slf4j.LoggerFactory;
import org.springframework.beans.factory.annotation.Value;
import org.springframework.security.core.userdetails.UserDetails;
import org.springframework.stereotype.Service;

import javax.crypto.SecretKey;
import java.nio.charset.StandardCharsets;
import java.util.Date;
import java.util.List;
import java.util.function.Function;

/**
 * JWT (JSON Web Token) creation and validation service.
 *
 * <p>What is a JWT?
 * A compact, URL-safe token with three Base64URL parts: {@code header.payload.signature}
 * <ul>
 *   <li><b>Header</b>: algorithm metadata (e.g. HS256).</li>
 *   <li><b>Payload</b>: claims about the user (subject, roles, expiry, etc.).</li>
 *   <li><b>Signature</b>: HMAC-SHA signature proving the token was issued by us
 *       and was not modified. Without the secret key, nobody can forge a valid signature.</li>
 * </ul>
 *
 * <p>Production notes:
 * <ul>
 *   <li>Keep the secret in an environment variable / secret manager, NEVER in source control.</li>
 *   <li>Use a strong random secret (>= 32 bytes for HS256).</li>
 *   <li>Keep token lifetime short; use refresh tokens for long sessions (out of scope here).</li>
 *   <li>Always validate signature, expiration, and subject before trusting claims.</li>
 * </ul>
 */
@Service
public class JwtService {

    private static final Logger log = LoggerFactory.getLogger(JwtService.class);

    private final SecretKey key;
    private final long expirationMs;
    private final String issuer;

    public JwtService(
            @Value("${app.jwt.secret}") String secret,
            @Value("${app.jwt.expiration-ms}") long expirationMs,
            @Value("${app.jwt.issuer:spring-security-learn}") String issuer) {
        // HS256 requires a key of at least 256 bits (32 bytes).
        // In production, inject this from an env var / secret manager (see application.properties).
        if (secret == null || secret.getBytes(StandardCharsets.UTF_8).length < 32) {
            throw new IllegalArgumentException("JWT secret must be at least 32 bytes. Configure app.jwt.secret / JWT_SECRET.");
        }
        this.key = Keys.hmacShaKeyFor(secret.getBytes(StandardCharsets.UTF_8));
        this.expirationMs = expirationMs;
        this.issuer = issuer;
    }

    /**
     * Builds a signed JWT for an authenticated user.
     *
     * @param username the authenticated username (stored as the token "subject")
     * @param roles    the user's roles/authorities (stored as a custom claim)
     * @return compact signed JWT string
     */
    public String generateToken(String username, List<String> roles) {
        Date now = new Date();
        Date expiry = new Date(now.getTime() + expirationMs);

        return Jwts.builder()
                .issuer(issuer)          // Who issued the token (validated on parse).
                .subject(username)       // Who the token is about.
                .claim("roles", roles)   // Application-specific authorization data.
                .issuedAt(now)           // When it was issued.
                .expiration(expiry)      // When it expires (MANDATORY for security).
                .signWith(key)           // Signs with HMAC-SHA using our secret.
                .compact();
    }

    /**
     * Parses and verifies a token.
     *
     * <p>Verification includes: signature check, expiration check, and issuer check.
     * Any tampering or expiry causes a JwtException.
     */
    private Claims extractAllClaims(String token) {
        return Jwts.parser()
                .verifyWith(key)          // Verify signature with our secret key.
                .requireIssuer(issuer)    // Reject tokens not issued by this application.
                .build()
                .parseSignedClaims(token) // Throws JwtException if invalid/expired/tampered.
                .getPayload();
    }

    private <T> T extractClaim(String token, Function<Claims, T> resolver) {
        return resolver.apply(extractAllClaims(token));
    }

    /** Returns the username (subject) from a verified token. */
    public String extractUsername(String token) {
        return extractClaim(token, Claims::getSubject);
    }

    /**
     * Validates token for the given user.
     *
     * <p>Checks performed:
     * <ul>
     *   <li>signature is valid (token not tampered) - done during parsing</li>
     *   <li>issuer matches - done during parsing</li>
     *   <li>token is not expired - done during parsing</li>
     *   <li>subject matches the loaded user (prevents token reuse across users)</li>
     *   <li>user account is still enabled</li>
     * </ul>
     */
    public boolean isTokenValid(String token, UserDetails userDetails) {
        try {
            String username = extractUsername(token);
            return username != null
                    && username.equals(userDetails.getUsername())
                    && userDetails.isEnabled();
        } catch (ExpiredJwtException e) {
            // Expected condition: token simply expired. Log at debug to avoid noise.
            log.debug("JWT rejected: token expired for subject='{}'", e.getClaims().getSubject());
            return false;
        } catch (JwtException | IllegalArgumentException e) {
            // Invalid signature, malformed token, wrong issuer, etc.
            // Do NOT log the token value (it is a credential).
            log.warn("JWT rejected: {}", e.getClass().getSimpleName());
            return false;
        }
    }
}

# Spring Security learning project

A small, heavily-commented Spring Boot project that demonstrates the most
important Spring Security concepts side by side:

| Concept | Where to look | How to try it |
|---|---|---|
| In-memory users + roles | `config/InMemoryUsersConfig.java` | run with the `memory` profile |
| DB-backed users + roles (JPA + H2) | `model/`, `repository/`, `security/UserDetailsServiceImpl.java` | default profile |
| Password hashing (BCrypt) | `SecurityConfig.passwordEncoder()` | `admin/admin123` |
| Security filter chain / URL rules | `config/SecurityConfig.java` | `GET /api/public/hello` vs `/api/user/me` |
| JWT login flow | `security/JwtService.java`, `security/JwtAuthFilter.java`, `AuthController` | `POST /api/auth/login` |
| Method-level security | `controller/AdminController.java` | login as `user`, call `/api/admin/hello` |
| Form login / HTTP Basic | `config/SecurityConfig.java` | open the app in a browser, or use `curl --user` |
| OAuth2 / "Login with GitHub" | `application.properties` + `application-local.properties` | set `GITHUB_CLIENT_ID`/`GITHUB_CLIENT_SECRET` |
| Global exception → JSON | `exception/GlobalExceptionHandler.java` | send a wrong password at login |

## Requirements

- Java 21
- Maven (a Maven Wrapper is included, so just use `.\mvnw`)

## Run

```bash
.\mvnw spring-boot:run
```

Configuration lives in two properties files (same pattern as the bachatgat project):

| File | When it's loaded | Purpose |
|---|---|---|
| `application.properties` | always | port, JWT secret, OAuth2 client registration |
| `application-local.properties` | profile `local` (active by default) | H2 database, JPA, H2 console, logging |

The app starts on **http://localhost:8084** and seeds two demo users into the
in-memory H2 database:

| Username | Password | Roles |
|---|---|---|
| `admin` | `admin123` | ROLE_ADMIN, ROLE_USER |
| `user` | `user123` | ROLE_USER |

Try the in-memory-user variant instead (no database involved):

```bash
.\mvnw spring-boot:run -Dspring-boot.run.profiles=memory
```

Useful extras:
- H2 web console: http://localhost:8084/h2-console → JDBC URL `jdbc:h2:mem:securitydb`, user `sa`, empty password.

## Try the API

### 1. Public endpoint (no auth)

```bash
curl http://localhost:8084/api/public/hello
```

### 2. Login and get a JWT

```bash
curl -X POST http://localhost:8084/api/auth/login ^
  -H "Content-Type: application/json" ^
  -d "{\"username\":\"admin\",\"password\":\"admin123\"}"
```

Response:

```json
{ "token": "eyJhbGciOi...", "username": "admin", "roles": ["ROLE_ADMIN", "ROLE_USER"] }
```

> 💡 Spring Security 7 marks the satisfied authentication factor on the
> `Authentication` result with an extra authority such as `FACTOR_PASSWORD`
> (built-in multi-factor support). This project strips those `FACTOR_*`
> entries in `AuthController.toRoles()` so the JWT only carries real roles.

### 3. Call a protected endpoint with the JWT

```bash
curl http://localhost:8084/api/user/me -H "Authorization: Bearer <token>"
```

### 4. Roles / method security (403 vs 200)

```bash
# as admin -> 200
curl http://localhost:8084/api/admin/hello -H "Authorization: Bearer <admin-token>"

# as user  -> 403 Forbidden (method-level @PreAuthorize)
curl http://localhost:8084/api/admin/hello -H "Authorization: Bearer <user-token>"
```

### 5. HTTP Basic (same users, no JWT needed)

```bash
curl --user admin:admin123 http://localhost:8084/api/user/me
```

### 6. OAuth2 login with GitHub (optional)

1. Create an OAuth App at https://github.com/settings/developers
   (Homepage URL `http://localhost:8084`, callback URL
   `http://localhost:8084/login/oauth2/code/github`).
2. Start the app with:

```bash
$env:GITHUB_CLIENT_ID="<client-id>"
$env:GITHUB_CLIENT_SECRET="<client-secret>"
.\mvnw spring-boot:run
```

3. Open http://localhost:8084/oauth2/authorization/github in a browser.

## How it fits together (reading order)

1. `SecurityConfig` builds the `SecurityFilterChain`: which URLs are open,
   which require login, which logins are enabled.
2. On `POST /api/auth/login`, `AuthenticationManager` checks the credentials
   using `UserDetailsService` + `PasswordEncoder` (BCrypt).
3. On success, `JwtService` mints a signed token. For DB-backed users the
   `UserDetailsServiceImpl` loaded the user (and their roles) from H2.
4. On every later request, `JwtAuthFilter` reads `Authorization: Bearer ...`,
   validates it and puts the identity into the `SecurityContext`.
5. `@PreAuthorize` on controller methods then checks the roles in that context.
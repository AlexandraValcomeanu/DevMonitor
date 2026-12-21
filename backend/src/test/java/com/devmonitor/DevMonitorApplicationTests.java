package com.devmonitor;

import com.devmonitor.auth.service.JwtService;
import com.devmonitor.auth.service.RefreshTokenService;
import com.devmonitor.common.security.JwtProperties;
import com.devmonitor.user.entity.User;
import com.devmonitor.user.enums.UserRole;
import com.devmonitor.user.repository.UserRepository;
import com.jayway.jsonpath.JsonPath;
import org.junit.jupiter.api.Test;
import org.junit.jupiter.params.ParameterizedTest;
import org.junit.jupiter.params.provider.CsvSource;
import org.springframework.beans.factory.annotation.Autowired;
import org.springframework.boot.test.context.SpringBootTest;
import org.springframework.boot.test.web.server.LocalServerPort;
import org.springframework.boot.testcontainers.service.connection.ServiceConnection;
import org.springframework.jdbc.core.JdbcTemplate;
import org.springframework.security.crypto.password.PasswordEncoder;
import org.springframework.security.oauth2.jose.jws.SignatureAlgorithm;
import org.springframework.security.oauth2.jwt.*;
import org.springframework.test.context.bean.override.convention.TestBean;
import org.testcontainers.junit.jupiter.Container;
import org.testcontainers.junit.jupiter.Testcontainers;
import org.testcontainers.postgresql.PostgreSQLContainer;

import java.net.HttpCookie;
import java.net.URI;
import java.net.http.HttpClient;
import java.net.http.HttpRequest;
import java.net.http.HttpResponse;
import java.nio.charset.StandardCharsets;
import java.security.KeyPair;
import java.security.KeyPairGenerator;
import java.security.MessageDigest;
import java.security.NoSuchAlgorithmException;
import java.time.Duration;
import java.time.Instant;
import java.util.HexFormat;
import java.util.List;
import java.util.Map;
import java.util.UUID;

import static org.assertj.core.api.Assertions.assertThat;

@Testcontainers
@SpringBootTest(webEnvironment = SpringBootTest.WebEnvironment.RANDOM_PORT)
class DevMonitorApplicationTests {

    private static final String REGISTER_PATH = "/api/v1/auth/register";
    private static final String TEST_PASSWORD = "TestPassword123!";
    private static final String LOGIN_PATH = "/api/v1/auth/login";
    private static final String PROFILE_PATH = "/api/v1/auth/me";
    private static final String STATUS_PATH = "/api/v1/system/status";
    private static final String CSRF_PATH = "/api/v1/auth/csrf";

    @Container
    @ServiceConnection
    static final PostgreSQLContainer postgres =
            new PostgreSQLContainer("postgres:17");

    @LocalServerPort
    private int port;

    @Autowired
    private JdbcTemplate jdbcTemplate;

    @Autowired
    private PasswordEncoder passwordEncoder;

    @Autowired
    private JwtService jwtService;

    @Autowired
    private RefreshTokenService refreshTokenService;

    @Autowired
    private UserRepository userRepository;

    @Autowired
    private JwtDecoder jwtDecoder;

    @Autowired
    private JwtEncoder jwtEncoder;

    @Autowired
    private JwtProperties jwtProperties;

    @TestBean(enforceOverride = true)
    private KeyPair jwtKeyPair;

    static KeyPair jwtKeyPair() throws NoSuchAlgorithmException {
        KeyPairGenerator generator = KeyPairGenerator.getInstance("RSA");
        generator.initialize(2048);

        return generator.generateKeyPair();
    }

    private final HttpClient httpClient = HttpClient.newHttpClient();

    @Test
    void contextLoads() {
    }

    @Test
    void shouldReturnUpHealthStatus() throws Exception {
        HttpResponse<String> response =
                sendGetRequest("/actuator/health");

        assertThat(response.statusCode()).isEqualTo(200);

        String status = JsonPath.read(response.body(), "$.status");

        assertThat(status).isEqualTo("UP");
    }

    @Test
    void shouldRejectUnauthenticatedSystemStatusRequest() throws Exception {
        HttpResponse<String> response =
                sendGetRequest("/api/v1/system/status");

        assertSecurityProblem(response, 401);
        assertThat(response.headers().firstValue("WWW-Authenticate").orElse(""))
                .startsWith("Bearer");
    }

    @Test
    void shouldRejectUnauthenticatedActuatorInfoRequest() throws Exception {
        HttpResponse<String> response =
                sendGetRequest("/actuator/info");

        assertSecurityProblem(response, 401);
        assertThat(response.headers().firstValue("WWW-Authenticate").orElse(""))
                .startsWith("Bearer");
    }

    @ParameterizedTest(name = "{0} -> system status {1}, actuator info {2}")
    @CsvSource({
            "VIEWER,    403, 403",
            "DEVELOPER, 200, 403",
            "ADMIN,     200, 200"
    })
    void shouldEnforceRolePermissions(
            UserRole role, int expectedStatus, int expectedInfo
    ) throws Exception {
        String email = "rbac-" + UUID.randomUUID() + "@example.com";
        userRepository.saveAndFlush(new User(
                "RBAC Test", email, passwordEncoder.encode(TEST_PASSWORD)
        ));

        // The fixture uses the Testcontainers database. Registration still assigns VIEWER.
        assertThat(jdbcTemplate.update(
                "UPDATE users SET role = ? WHERE email = ?", role.name(), email
        )).isEqualTo(1);

        var login = sendLoginRequest(email, TEST_PASSWORD);
        assertThat(login.statusCode()).isEqualTo(200);
        String token = JsonPath.read(login.body(), "$.accessToken");

        var profile = sendAuthenticatedGetRequest(PROFILE_PATH, token);
        assertThat(profile.statusCode()).isEqualTo(200);
        String profileRole = JsonPath.read(profile.body(), "$.role");
        assertThat(profileRole).isEqualTo(role.name());

        var health = sendAuthenticatedGetRequest("/actuator/health", token);
        assertThat(health.statusCode()).isEqualTo(200);

        var status = sendAuthenticatedGetRequest(STATUS_PATH, token);
        var info = sendAuthenticatedGetRequest("/actuator/info", token);
        assertThat(status.statusCode()).isEqualTo(expectedStatus);
        assertThat(info.statusCode()).isEqualTo(expectedInfo);

        if (expectedStatus == 403) {
            assertSecurityProblem(status, 403);
        }
        if (expectedInfo == 403) {
            assertSecurityProblem(info, 403);
        }
    }

    @Test
    void shouldUseCurrentRoleWhenRefreshingAfterDemotion() throws Exception {
        String email = "demotion-" + UUID.randomUUID() + "@example.com";
        userRepository.saveAndFlush(new User(
                "Role Change", email, passwordEncoder.encode(TEST_PASSWORD)
        ));
        jdbcTemplate.update("UPDATE users SET role = 'ADMIN' WHERE email = ?", email);

        var login = sendLoginRequest(email, TEST_PASSWORD);
        assertThat(login.statusCode()).isEqualTo(200);
        String adminToken = JsonPath.read(login.body(), "$.accessToken");
        assertThat(sendAuthenticatedGetRequest("/actuator/info", adminToken).statusCode())
                .isEqualTo(200);

        jdbcTemplate.update("UPDATE users SET role = 'VIEWER' WHERE email = ?", email);
        var refreshed = sessionPost("/refresh", refreshCookie(login), true);
        assertThat(refreshed.statusCode()).isEqualTo(200);
        String viewerToken = JsonPath.read(refreshed.body(), "$.accessToken");
        assertThat(jwtDecoder.decode(viewerToken).getClaimAsStringList("roles"))
                .containsExactly("VIEWER");
        assertSecurityProblem(sendAuthenticatedGetRequest("/actuator/info", viewerToken), 403);
        assertSecurityProblem(sendAuthenticatedGetRequest(STATUS_PATH, viewerToken), 403);
    }

    @Test
    void shouldRejectDisabledAccountWhenLoadingProfile() throws Exception {
        var login = loginForSessionTest();
        String token = JsonPath.read(login.body(), "$.accessToken");
        long userId = Long.parseLong(jwtDecoder.decode(token).getSubject());
        assertThat(jdbcTemplate.update(
                "UPDATE users SET enabled = false WHERE id = ?", userId
        )).isEqualTo(1);
        assertSecurityProblem(sendAuthenticatedGetRequest(PROFILE_PATH, token), 401);
    }

    private void assertSecurityProblem(HttpResponse<String> response, int status) {
        assertThat(response.statusCode()).isEqualTo(status);
        assertThat(response.headers().firstValue("Content-Type").orElse(""))
                .startsWith("application/problem+json");
        Map<String, Object> problem = JsonPath.read(response.body(), "$");
        assertThat(problem).containsEntry("status", status)
                .containsKeys("title", "detail")
                .doesNotContainKeys("accessToken", "refreshToken", "trace");
    }

    @Test
    void shouldApplyDatabaseMigrations() {
        Integer appliedMigrations = jdbcTemplate.queryForObject(
                """
                        SELECT COUNT(*)
                        FROM flyway_schema_history
                        WHERE version IN ('1', '2', '3')
                          AND success = true
                        """,
                Integer.class
        );

        Boolean monitoredEndpointsExists = jdbcTemplate.queryForObject(
                """
                        SELECT to_regclass('public.monitored_endpoints')
                            IS NOT NULL
                        """,
                Boolean.class
        );

        Boolean usersExists = jdbcTemplate.queryForObject(
                """
                        SELECT to_regclass('public.users')
                            IS NOT NULL
                        """,
                Boolean.class
        );

        Boolean refreshTokensExists = jdbcTemplate.queryForObject(
                """
                        SELECT to_regclass('public.refresh_tokens')
                            IS NOT NULL
                        """,
                Boolean.class
        );

        assertThat(appliedMigrations).isEqualTo(3);
        assertThat(monitoredEndpointsExists).isTrue();
        assertThat(usersExists).isTrue();
        assertThat(refreshTokensExists).isTrue();
    }

    @Test
    void shouldRegisterUserSuccessfully() throws Exception {
        String email = "registration@example.com";

        HttpResponse<String> response = sendRegistrationRequest(
                "Registration User",
                email,
                TEST_PASSWORD
        );

        assertThat(response.statusCode()).isEqualTo(201);

        String role = JsonPath.read(response.body(), "$.role");
        String registeredEmail = JsonPath.read(response.body(), "$.email");

        assertThat(role).isEqualTo("VIEWER");
        assertThat(registeredEmail).isEqualTo(email);

        assertThat(response.body())
                .doesNotContain("\"password\"", "\"passwordHash\"");

        String storedHash = jdbcTemplate.queryForObject(
                "SELECT password_hash FROM users WHERE email = ?",
                String.class,
                email
        );

        assertThat(storedHash).isNotEqualTo(TEST_PASSWORD);
        assertThat(passwordEncoder.matches(TEST_PASSWORD, storedHash))
                .isTrue();
    }

    @Test
    void shouldRejectDuplicateEmail() throws Exception {
        HttpResponse<String> firstResponse = sendRegistrationRequest(
                "First User",
                "duplicate@example.com",
                TEST_PASSWORD
        );

        HttpResponse<String> secondResponse = sendRegistrationRequest(
                "Second User",
                "DUPLICATE@example.com",
                TEST_PASSWORD
        );

        assertThat(firstResponse.statusCode()).isEqualTo(201);
        assertThat(secondResponse.statusCode()).isEqualTo(409);

        assertThat(countUsersByEmail("duplicate@example.com"))
                .isEqualTo(1);
    }

    @Test
    void shouldRejectInvalidRegistrationData() throws Exception {
        HttpResponse<String> response = sendRegistrationRequest(
                "",
                "invalid-email",
                "123"
        );

        assertThat(response.statusCode()).isEqualTo(400);

        Map<String, String> errors =
                JsonPath.read(response.body(), "$.errors");

        assertThat(errors)
                .containsKeys("fullName", "email", "password");
    }

    @Test
    void shouldRejectMalformedJson() throws Exception {
        HttpRequest request = createPostRequest("{");

        HttpResponse<String> response = httpClient.send(
                request,
                HttpResponse.BodyHandlers.ofString()
        );

        assertThat(response.statusCode()).isEqualTo(400);
    }

    @Test
    void shouldRejectPasswordExceedingBcryptByteLimit() throws Exception {
        String password = "é".repeat(40);

        HttpResponse<String> response = sendRegistrationRequest(
                "Unicode User",
                "unicode@example.com",
                password
        );

        assertThat(response.statusCode()).isEqualTo(400);
    }

    @Test
    void shouldPreventConcurrentDuplicateRegistrations()
            throws Exception {
        String email = "concurrent@example.com";

        String body = createRegistrationBody(
                "Concurrent User",
                email,
                TEST_PASSWORD
        );

        HttpRequest request = createPostRequest(body);

        var firstRequest = httpClient.sendAsync(
                request,
                HttpResponse.BodyHandlers.ofString()
        );

        var secondRequest = httpClient.sendAsync(
                request,
                HttpResponse.BodyHandlers.ofString()
        );

        List<Integer> statusCodes = List.of(
                firstRequest.join().statusCode(),
                secondRequest.join().statusCode()
        );

        assertThat(statusCodes)
                .containsExactlyInAnyOrder(201, 409);

        assertThat(countUsersByEmail(email)).isEqualTo(1);
    }

    @Test
    void shouldLoginAndReturnCurrentUserProfile() throws Exception {

        String email = "login@example.com";

        HttpResponse<String> registration = sendRegistrationRequest(
                "Login User",
                email,
                TEST_PASSWORD
        );

        assertThat(registration.statusCode()).isEqualTo(201);

        HttpResponse<String> login =
                sendLoginRequest(email, TEST_PASSWORD);

        assertThat(login.statusCode()).isEqualTo(200);

        String token = JsonPath.read(login.body(), "$.accessToken");
        String tokenType = JsonPath.read(login.body(), "$.tokenType");
        Number expiresIn = JsonPath.read(login.body(), "$.expiresIn");

        assertThat(token).isNotBlank();
        assertThat(tokenType).isEqualTo("Bearer");

        assertThat(expiresIn.longValue())
                .isEqualTo(jwtProperties.accessTokenExpiration().toSeconds());

        HttpResponse<String> profile =
                sendAuthenticatedGetRequest(PROFILE_PATH, token);

        assertThat(profile.statusCode()).isEqualTo(200);

        Map<String, Object> data = JsonPath.read(profile.body(), "$");

        assertThat(data)
                .containsEntry("email", email)
                .containsEntry("fullName", "Login User")
                .containsEntry("role", "VIEWER")
                .containsKeys("id", "createdAt")
                .doesNotContainKeys("password", "passwordHash");
    }

    @Test
    void shouldRejectIncorrectPassword() throws Exception {

        String email = "wrong-password@example.com";

        HttpResponse<String> registration = sendRegistrationRequest(
                "Password User",
                email,
                TEST_PASSWORD
        );

        assertThat(registration.statusCode()).isEqualTo(201);

        HttpResponse<String> response =
                sendLoginRequest(email, "WrongPassword123!");

        assertThat(response.statusCode()).isEqualTo(401);
        assertThat(response.body()).doesNotContain("accessToken");
    }

    @Test
    void shouldRejectUnknownUser() throws Exception {

        HttpResponse<String> response = sendLoginRequest(
                "unknown@example.com",
                TEST_PASSWORD
        );

        assertThat(response.statusCode()).isEqualTo(401);
        assertThat(response.body()).doesNotContain("accessToken");
    }

    @Test
    void shouldRejectDisabledUser() throws Exception {

        String email = "disabled@example.com";

        HttpResponse<String> registration = sendRegistrationRequest(
                "Disabled User",
                email,
                TEST_PASSWORD
        );

        assertThat(registration.statusCode()).isEqualTo(201);

        int updatedRows = jdbcTemplate.update(
                "UPDATE users SET enabled = false WHERE email = ?",
                email
        );

        assertThat(updatedRows).isEqualTo(1);

        HttpResponse<String> response =
                sendLoginRequest(email, TEST_PASSWORD);

        assertThat(response.statusCode()).isEqualTo(401);
    }

    @Test
    void shouldRejectProfileRequestWithoutToken() throws Exception {

        HttpResponse<String> response = sendGetRequest(PROFILE_PATH);

        assertSecurityProblem(response, 401);
        assertThat(response.headers().firstValue("WWW-Authenticate").orElse(""))
                .startsWith("Bearer");
    }

    @Test
    void shouldRejectTokenWithModifiedSignature() throws Exception {

        Jwt jwt = jwtService.generateAccessToken(
                1L,
                UserRole.VIEWER
        );

        String token = jwt.getTokenValue();

        int signatureStart = token.lastIndexOf('.') + 1;

        char replacement =
                token.charAt(signatureStart) == 'A' ? 'B' : 'A';

        String modifiedToken =
                token.substring(0, signatureStart)
                        + replacement
                        + token.substring(signatureStart + 1);

        HttpResponse<String> response =
                sendAuthenticatedGetRequest(
                        STATUS_PATH,
                        modifiedToken
                );

        assertSecurityProblem(response, 401);
        assertThat(response.headers().firstValue("WWW-Authenticate").orElse(""))
                .startsWith("Bearer");
    }

    @Test
    void shouldRejectExpiredToken() throws Exception {

        Instant now = Instant.now();

        JwtClaimsSet claims = JwtClaimsSet.builder()
                .issuer(jwtProperties.issuer())
                .subject("1")
                .audience(List.of(jwtProperties.audience()))
                .issuedAt(now.minusSeconds(1200))
                .expiresAt(now.minusSeconds(300))
                .claim("roles", List.of("VIEWER"))
                .build();

        JwsHeader header = JwsHeader
                .with(SignatureAlgorithm.RS256)
                .build();

        String expiredToken = jwtEncoder.encode(
                JwtEncoderParameters.from(header, claims)
        ).getTokenValue();

        HttpResponse<String> response =
                sendAuthenticatedGetRequest(
                        STATUS_PATH,
                        expiredToken
                );

        assertSecurityProblem(response, 401);
        assertThat(response.headers().firstValue("WWW-Authenticate").orElse(""))
                .startsWith("Bearer");
    }

    @Test
    void shouldGenerateAndValidateAccessToken() {

        Jwt generatedToken = jwtService.generateAccessToken(
                1L,
                UserRole.VIEWER
        );

        Jwt decodedToken = jwtDecoder.decode(
                generatedToken.getTokenValue()
        );

        assertThat(decodedToken.getSubject())
                .isEqualTo("1");

        assertThat(decodedToken.getAudience())
                .contains(jwtProperties.audience());

        assertThat(decodedToken.getClaimAsStringList("roles"))
                .containsExactly("VIEWER");

        assertThat(decodedToken.getId())
                .isNotBlank();

        assertThat(decodedToken.getExpiresAt())
                .isEqualTo(
                        decodedToken.getIssuedAt()
                                .plus(jwtProperties.accessTokenExpiration())
                );
    }

    @Test
    void shouldRotateSessionAndAcceptNewAccessToken() throws Exception {
        var login = loginForSessionTest();
        String originalCookie = refreshCookie(login);
        assertSessionResponse(login, originalCookie);

        var refreshed = sessionPost("/refresh", originalCookie, true);
        String newCookie = refreshCookie(refreshed);
        assertSessionResponse(refreshed, newCookie);
        assertThat(newCookie.equals(originalCookie)).isFalse();

        String oldJwt = JsonPath.read(login.body(), "$.accessToken");
        String newJwt = JsonPath.read(refreshed.body(), "$.accessToken");
        assertThat(newJwt.equals(oldJwt)).isFalse();

        var profile = sendAuthenticatedGetRequest(PROFILE_PATH, newJwt);
        assertThat(profile.statusCode()).isEqualTo(200);
        assertThat(jwtDecoder.decode(newJwt).getSubject())
                .isEqualTo(jwtDecoder.decode(oldJwt).getSubject());
    }

    @Test
    void shouldRejectReplayedCookieAndRevokeItsSuccessor() throws Exception {
        String original = refreshCookie(loginForSessionTest());
        var refreshed = sessionPost("/refresh", original, true);
        assertThat(refreshed.statusCode()).isEqualTo(200);
        String successor = refreshCookie(refreshed);

        var replay = sessionPost("/refresh", original, true);
        assertThat(replay.statusCode()).isEqualTo(401);
        assertRefreshCookieCleared(replay);

        assertThat(sessionPost("/refresh", successor, true).statusCode())
                .isEqualTo(401);
    }

    @Test
    void shouldClearCookieAndRevokeSessionOnLogout() throws Exception {
        String cookie = refreshCookie(loginForSessionTest());
        var logout = sessionPost("/logout", cookie, true);

        assertThat(logout.statusCode()).isEqualTo(204);
        assertThat(logout.body()).isEmpty();
        assertRefreshCookieCleared(logout);
        assertThat(sessionPost("/refresh", cookie, true).statusCode())
                .isEqualTo(401);
    }

    @Test
    void shouldRejectRefreshWithoutAValidCookie() throws Exception {
        var missing = sessionPost("/refresh", null, true);
        assertSecurityProblem(missing, 401);
        assertRefreshCookieCleared(missing);

        var invalid = sessionPost("/refresh", "devmonitor_refresh=unknown", true);
        assertThat(invalid.statusCode()).isEqualTo(401);
        assertRefreshCookieCleared(invalid);
    }

    @Test
    void shouldAllowRepeatedLogoutWithoutCookieWithValidCsrf() throws Exception {
        var logout = sessionPost("/logout", null, true);
        assertThat(logout.statusCode()).isEqualTo(204);
        assertRefreshCookieCleared(logout);
        assertThat(sessionPost("/logout", null, true).statusCode()).isEqualTo(204);
    }

    @Test
    void shouldRequireCsrfForRefreshAndLogoutBeforeChangingSession() throws Exception {
        String cookie = refreshCookie(loginForSessionTest());

        assertThat(sessionPost("/refresh", cookie, false).statusCode()).isEqualTo(403);
        assertThat(sessionPost("/logout", cookie, false).statusCode()).isEqualTo(403);
        assertThat(sessionPost("/refresh", cookie, true).statusCode()).isEqualTo(200);
    }

    private HttpResponse<String> loginForSessionTest() throws Exception {
        String email = "session-" + UUID.randomUUID() + "@example.com";
        userRepository.saveAndFlush(new User(
                "Session Test", email, passwordEncoder.encode(TEST_PASSWORD)
        ));

        var login = sendLoginRequest(email, TEST_PASSWORD);
        assertThat(login.statusCode()).isEqualTo(200);
        return login;
    }

    private HttpResponse<String> sessionPost(
            String endpoint, String refreshCookie, boolean includeCsrfHeader
    ) throws Exception {
        String csrf = obtainCsrfToken();
        String cookies = "XSRF-TOKEN=" + csrf;
        if (refreshCookie != null) {
            cookies += "; " + refreshCookie;
        }

        var request = HttpRequest.newBuilder()
                .uri(URI.create("http://localhost:" + port + "/api/v1/auth" + endpoint))
                .header("Cookie", cookies)
                .timeout(Duration.ofSeconds(15))
                .POST(HttpRequest.BodyPublishers.noBody());

        if (includeCsrfHeader) {
            request.header("X-XSRF-TOKEN", csrf);
        }

        return httpClient.send(request.build(), HttpResponse.BodyHandlers.ofString());
    }

    private String refreshCookieHeader(HttpResponse<String> response) {
        return response.headers().allValues("Set-Cookie").stream()
                .filter(header -> header.startsWith("devmonitor_refresh="))
                .findFirst()
                .orElseThrow(() -> new AssertionError("Missing refresh cookie"));
    }

    private String refreshCookie(HttpResponse<String> response) {
        return refreshCookieHeader(response).split(";", 2)[0];
    }

    private void assertSessionResponse(HttpResponse<String> response, String cookie) {
        assertThat(response.statusCode()).isEqualTo(200);
        String header = refreshCookieHeader(response);
        assertThat(header.contains("HttpOnly")).isTrue();
        assertThat(header.contains("SameSite=Strict")).isTrue();
        assertThat(header.contains("Path=/api/v1/auth")).isTrue();
        String value = cookie.substring(cookie.indexOf('=') + 1);
        assertThat(value.isBlank()).isFalse();
        assertThat(response.body().contains(value)).isFalse();

        Map<String, Object> body = JsonPath.read(response.body(), "$");
        assertThat(body.keySet()).containsExactlyInAnyOrder(
                "accessToken", "tokenType", "expiresIn"
        );
        assertThat(body.get("tokenType")).isEqualTo("Bearer");
        assertThat(((Number) body.get("expiresIn")).longValue())
                .isEqualTo(jwtProperties.accessTokenExpiration().toSeconds());
    }

    private void assertRefreshCookieCleared(HttpResponse<String> response) {
        String header = refreshCookieHeader(response);
        assertThat(header.startsWith("devmonitor_refresh=;")).isTrue();
        assertThat(header.contains("Max-Age=0")).isTrue();
        assertThat(header.contains("Path=/api/v1/auth")).isTrue();
    }

    @Test
    void shouldIssueAndStoreHashedRefreshToken() throws Exception {

        Long userId = createRefreshTokenUser();

        RefreshTokenService.IssuedToken token =
                refreshTokenService.issue(userId);

        assertThat(token.value()).isNotBlank();
        assertThat(token.value()).hasSize(43);
        assertThat(token.userId()).isEqualTo(userId);
        assertThat(token.role()).isEqualTo(UserRole.VIEWER);
        assertThat(token.expiresAt()).isAfter(Instant.now());

        String storedHash = jdbcTemplate.queryForObject(
                """
                        SELECT token_hash
                        FROM refresh_tokens
                        WHERE user_id = ?
                        """,
                String.class,
                userId
        );

        String expectedHash = HexFormat.of().formatHex(
                MessageDigest.getInstance("SHA-256")
                        .digest(token.value().getBytes(StandardCharsets.UTF_8))
        );

        assertThat(storedHash).hasSize(64);
        assertThat(storedHash).isNotEqualTo(token.value());
        assertThat(storedHash).isEqualTo(expectedHash);
    }

    @Test
    void shouldRotateRefreshTokenSuccessfully() {

        Long userId = createRefreshTokenUser();

        var originalToken = refreshTokenService.issue(userId);

        var rotatedToken = refreshTokenService
                .rotate(originalToken.value())
                .orElseThrow();

        assertThat(rotatedToken.value())
                .isNotEqualTo(originalToken.value());

        assertThat(rotatedToken.userId())
                .isEqualTo(originalToken.userId());

        assertThat(rotatedToken.expiresAt())
                .isEqualTo(originalToken.expiresAt());

        Integer activeTokens = jdbcTemplate.queryForObject(
                """
                        SELECT COUNT(*)
                        FROM refresh_tokens
                        WHERE user_id = ?
                          AND used_at IS NULL
                          AND revoked_at IS NULL
                          AND expires_at > CURRENT_TIMESTAMP
                        """,
                Integer.class,
                userId
        );

        assertThat(activeTokens).isEqualTo(1);
    }

    @Test
    void shouldRevokeTokenFamilyWhenRefreshTokenIsReused() {

        Long userId = createRefreshTokenUser();

        var originalToken = refreshTokenService.issue(userId);

        var secondSession = refreshTokenService.issue(userId);

        var rotatedToken = refreshTokenService
                .rotate(originalToken.value())
                .orElseThrow();

        var reusedTokenResult = refreshTokenService
                .rotate(originalToken.value());

        assertThat(reusedTokenResult).isEmpty();

        var revokedTokenResult = refreshTokenService
                .rotate(rotatedToken.value());

        assertThat(revokedTokenResult).isEmpty();

        var secondSessionResult = refreshTokenService
                .rotate(secondSession.value());

        assertThat(secondSessionResult).isPresent();
    }

    @Test
    void shouldRevokeRefreshTokenOnLogout() {

        Long userId = createRefreshTokenUser();

        var token = refreshTokenService.issue(userId);

        refreshTokenService.revoke(token.value());

        var result = refreshTokenService.rotate(token.value());

        assertThat(result).isEmpty();

        Boolean revoked = jdbcTemplate.queryForObject(
                """
                        SELECT revoked_at IS NOT NULL
                        FROM refresh_tokens
                        WHERE user_id = ?
                        """,
                Boolean.class,
                userId
        );

        assertThat(revoked).isTrue();
    }

    @Test
    void shouldRejectExpiredRefreshToken() {

        Long userId = createRefreshTokenUser();

        var token = refreshTokenService.issue(userId);

        jdbcTemplate.update(
                """
                        UPDATE refresh_tokens
                        SET created_at = CURRENT_TIMESTAMP - INTERVAL '8 days',
                            expires_at = CURRENT_TIMESTAMP - INTERVAL '1 day'
                        WHERE user_id = ?
                        """,
                userId
        );

        var result = refreshTokenService.rotate(token.value());

        assertThat(result).isEmpty();
    }

    @Test
    void shouldRejectRefreshTokenForDisabledUser() {

        Long userId = createRefreshTokenUser();

        var token = refreshTokenService.issue(userId);

        jdbcTemplate.update(
                """
                        UPDATE users
                        SET enabled = false
                        WHERE id = ?
                        """,
                userId
        );

        var result = refreshTokenService.rotate(token.value());

        assertThat(result).isEmpty();

        Boolean revoked = jdbcTemplate.queryForObject(
                """
                        SELECT revoked_at IS NOT NULL
                        FROM refresh_tokens
                        WHERE user_id = ?
                        """,
                Boolean.class,
                userId
        );

        assertThat(revoked).isTrue();
    }

    @Test
    void shouldRejectInvalidRefreshTokens() {

        assertThat(refreshTokenService.rotate(null))
                .isEmpty();

        assertThat(refreshTokenService.rotate(""))
                .isEmpty();

        assertThat(refreshTokenService.rotate("   "))
                .isEmpty();

        assertThat(refreshTokenService.rotate("invalid-refresh-token"))
                .isEmpty();
    }

    @Test
    void shouldGenerateCsrfCookie() throws Exception {

        HttpResponse<String> response = sendGetRequest(CSRF_PATH);

        assertThat(response.statusCode()).isEqualTo(204);

        HttpCookie csrfCookie = response.headers()
                .allValues("Set-Cookie")
                .stream()
                .flatMap(header -> HttpCookie.parse(header).stream())
                .filter(cookie -> "XSRF-TOKEN".equals(cookie.getName()))
                .findFirst()
                .orElseThrow();

        assertThat(csrfCookie.getValue()).isNotBlank();

        assertThat(csrfCookie.isHttpOnly()).isFalse();
    }

    @Test
    void shouldRejectLoginWithoutCsrfToken() throws Exception {

        String body = """
                {
                    "email": "test@example.com",
                    "password": "TestPassword123!"
                }
                """;

        HttpRequest request = HttpRequest.newBuilder()
                .uri(URI.create("http://localhost:" + port + LOGIN_PATH))
                .header("Content-Type", "application/json")
                .timeout(Duration.ofSeconds(10))
                .POST(HttpRequest.BodyPublishers.ofString(body))
                .build();

        HttpResponse<String> response = httpClient.send(
                request,
                HttpResponse.BodyHandlers.ofString()
        );

        assertThat(response.statusCode()).isEqualTo(403);
    }

    @Test
    void shouldRejectInvalidCsrfToken() throws Exception {

        String csrfToken = obtainCsrfToken();

        String body = createRegistrationBody(
                "CSRF Test User",
                "csrf@example.com",
                TEST_PASSWORD
        );

        HttpRequest request = HttpRequest.newBuilder()
                .uri(URI.create("http://localhost:" + port + REGISTER_PATH))
                .header("Content-Type", "application/json")
                .header("Cookie", "XSRF-TOKEN=" + csrfToken)
                .header("X-XSRF-TOKEN", "invalid-csrf-token")
                .timeout(Duration.ofSeconds(10))
                .POST(HttpRequest.BodyPublishers.ofString(body))
                .build();

        HttpResponse<String> response = httpClient.send(
                request,
                HttpResponse.BodyHandlers.ofString()
        );

        assertThat(response.statusCode()).isEqualTo(403);

        assertThat(countUsersByEmail("csrf@example.com"))
                .isZero();
    }

    private HttpResponse<String> sendLoginRequest(
            String email,
            String password
    ) throws Exception {

        String body = """
                {
                    "email": "%s",
                    "password": "%s"
                }
                """.formatted(email, password);

        HttpRequest request = createCsrfPostRequest(
                LOGIN_PATH,
                body
        );

        return httpClient.send(
                request,
                HttpResponse.BodyHandlers.ofString()
        );
    }

    private HttpResponse<String> sendAuthenticatedGetRequest(
            String path,
            String token
    ) throws Exception {

        HttpRequest request = HttpRequest.newBuilder()
                .uri(URI.create("http://localhost:" + port + path))
                .header("Authorization", "Bearer " + token)
                .timeout(Duration.ofSeconds(10))
                .GET()
                .build();

        return httpClient.send(
                request,
                HttpResponse.BodyHandlers.ofString()
        );
    }

    private Integer countUsersByEmail(String email) {
        return jdbcTemplate.queryForObject(
                "SELECT COUNT(*) FROM users WHERE email = ?",
                Integer.class,
                email
        );
    }

    private HttpResponse<String> sendRegistrationRequest(
            String fullName,
            String email,
            String password
    ) throws Exception {

        String body = createRegistrationBody(
                fullName,
                email,
                password
        );

        return httpClient.send(
                createPostRequest(body),
                HttpResponse.BodyHandlers.ofString()
        );
    }

    private String createRegistrationBody(
            String fullName,
            String email,
            String password
    ) {
        return """
                {
                    "fullName": "%s",
                    "email": "%s",
                    "password": "%s"
                }
                """.formatted(fullName, email, password);
    }

    private HttpRequest createPostRequest(String body)
            throws Exception {

        return createCsrfPostRequest(REGISTER_PATH, body);
    }

    private HttpResponse<String> sendGetRequest(String path)
            throws Exception {

        HttpRequest request = HttpRequest.newBuilder()
                .uri(URI.create("http://localhost:" + port + path))
                .timeout(Duration.ofSeconds(5))
                .GET()
                .build();

        return httpClient.send(
                request,
                HttpResponse.BodyHandlers.ofString()
        );
    }

    private Long createRefreshTokenUser() {

        String email = "refresh-" + UUID.randomUUID() + "@example.com";

        User user = new User(
                "Refresh Token User",
                email,
                passwordEncoder.encode(TEST_PASSWORD)
        );

        return userRepository.saveAndFlush(user).getId();
    }

    private String obtainCsrfToken() throws Exception {

        HttpResponse<String> response = sendGetRequest(CSRF_PATH);

        assertThat(response.statusCode()).isEqualTo(204);

        return response.headers()
                .allValues("Set-Cookie")
                .stream()
                .flatMap(header -> HttpCookie.parse(header).stream())
                .filter(cookie -> "XSRF-TOKEN".equals(cookie.getName()))
                .map(HttpCookie::getValue)
                .findFirst()
                .orElseThrow(() ->
                        new IllegalStateException("CSRF cookie not found")
                );
    }

    private HttpRequest createCsrfPostRequest(
            String path,
            String body
    ) throws Exception {

        String csrfToken = obtainCsrfToken();

        return HttpRequest.newBuilder()
                .uri(URI.create("http://localhost:" + port + path))
                .header("Content-Type", "application/json")
                .header("Cookie", "XSRF-TOKEN=" + csrfToken)
                .header("X-XSRF-TOKEN", csrfToken)
                .timeout(Duration.ofSeconds(15))
                .POST(HttpRequest.BodyPublishers.ofString(body))
                .build();
    }
}
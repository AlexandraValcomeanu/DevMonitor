package com.devmonitor;

import com.devmonitor.auth.service.JwtService;
import com.devmonitor.auth.service.RefreshTokenService;
import com.devmonitor.common.security.JwtProperties;
import com.devmonitor.user.entity.User;
import com.devmonitor.user.enums.UserRole;
import com.devmonitor.user.repository.UserRepository;
import com.jayway.jsonpath.JsonPath;
import org.junit.jupiter.api.Test;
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

        assertThat(response.statusCode()).isEqualTo(401);
    }

    @Test
    void shouldRejectUnauthenticatedActuatorInfoRequest() throws Exception {
        HttpResponse<String> response =
                sendGetRequest("/actuator/info");

        assertThat(response.statusCode()).isEqualTo(401);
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
    void shouldPreventConcurrentDuplicateRegistrations() {
        String email = "concurrent@example.com";

        String body = createRegistrationBody(
                "Concurrent User",
                email,
                TEST_PASSWORD
        );

        var firstRequest = httpClient.sendAsync(
                createPostRequest(body),
                HttpResponse.BodyHandlers.ofString()
        );

        var secondRequest = httpClient.sendAsync(
                createPostRequest(body),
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

        assertThat(response.statusCode()).isEqualTo(401);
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

        assertThat(response.statusCode()).isEqualTo(401);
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

        assertThat(response.statusCode()).isEqualTo(401);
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

        HttpRequest request = HttpRequest.newBuilder()
                .uri(URI.create("http://localhost:" + port + LOGIN_PATH))
                .header("Content-Type", "application/json")
                .timeout(Duration.ofSeconds(15))
                .POST(HttpRequest.BodyPublishers.ofString(body))
                .build();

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

    private HttpRequest createPostRequest(String body) {
        return HttpRequest.newBuilder()
                .uri(URI.create(
                        "http://localhost:" + port + REGISTER_PATH
                ))
                .header("Content-Type", "application/json")
                .timeout(Duration.ofSeconds(15))
                .POST(HttpRequest.BodyPublishers.ofString(body))
                .build();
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
}
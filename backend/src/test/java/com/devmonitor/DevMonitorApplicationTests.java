package com.devmonitor;

import com.jayway.jsonpath.JsonPath;
import org.junit.jupiter.api.Test;
import org.springframework.beans.factory.annotation.Autowired;
import org.springframework.boot.test.context.SpringBootTest;
import org.springframework.boot.test.web.server.LocalServerPort;
import org.springframework.boot.testcontainers.service.connection.ServiceConnection;
import org.springframework.jdbc.core.JdbcTemplate;
import org.springframework.security.crypto.password.PasswordEncoder;
import org.testcontainers.junit.jupiter.Container;
import org.testcontainers.junit.jupiter.Testcontainers;
import org.testcontainers.postgresql.PostgreSQLContainer;

import java.net.URI;
import java.net.http.HttpClient;
import java.net.http.HttpRequest;
import java.net.http.HttpResponse;
import java.time.Duration;
import java.util.List;
import java.util.Map;

import static org.assertj.core.api.Assertions.assertThat;

@Testcontainers
@SpringBootTest(webEnvironment = SpringBootTest.WebEnvironment.RANDOM_PORT)
class DevMonitorApplicationTests {

    private static final String REGISTER_PATH = "/api/v1/auth/register";
    private static final String TEST_PASSWORD = "TestPassword123!";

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
                WHERE version IN ('1', '2')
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

        assertThat(appliedMigrations).isEqualTo(2);
        assertThat(monitoredEndpointsExists).isTrue();
        assertThat(usersExists).isTrue();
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
}
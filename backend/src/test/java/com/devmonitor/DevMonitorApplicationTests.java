package com.devmonitor;

import com.jayway.jsonpath.JsonPath;
import org.junit.jupiter.api.Test;
import org.springframework.boot.test.context.SpringBootTest;
import org.springframework.boot.test.web.server.LocalServerPort;
import org.springframework.boot.testcontainers.service.connection.ServiceConnection;
import org.testcontainers.junit.jupiter.Container;
import org.testcontainers.junit.jupiter.Testcontainers;
import org.testcontainers.postgresql.PostgreSQLContainer;

import java.net.URI;
import java.net.http.HttpClient;
import java.net.http.HttpRequest;
import java.net.http.HttpResponse;
import java.time.Duration;

import org.springframework.beans.factory.annotation.Autowired;
import org.springframework.jdbc.core.JdbcTemplate;

import static org.assertj.core.api.Assertions.assertThat;

@Testcontainers
@SpringBootTest(webEnvironment = SpringBootTest.WebEnvironment.RANDOM_PORT)
class DevMonitorApplicationTests {

    @Container
    @ServiceConnection
    static final PostgreSQLContainer postgres =
            new PostgreSQLContainer("postgres:17");

    @LocalServerPort
    private int port;

    @Autowired
    private JdbcTemplate jdbcTemplate;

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
    void shouldReturnRunningSystemStatus() throws Exception {
        HttpResponse<String> response =
                sendGetRequest("/api/v1/system/status");

        assertThat(response.statusCode()).isEqualTo(200);

        String application = JsonPath.read(response.body(), "$.application");
        String status = JsonPath.read(response.body(), "$.status");

        assertThat(application).isEqualTo("DevMonitor");
        assertThat(status).isEqualTo("RUNNING");
    }

    private HttpResponse<String> sendGetRequest(String path) throws Exception {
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

    @Test
    void shouldApplyDatabaseMigration() {
        Boolean migrationApplied = jdbcTemplate.queryForObject(
                """
                SELECT EXISTS (
                    SELECT 1
                    FROM flyway_schema_history
                    WHERE version = '1' AND success = true
                )
                """,
                Boolean.class
        );

        Boolean tableExists = jdbcTemplate.queryForObject(
                """
                SELECT to_regclass('public.monitored_endpoints')
                    IS NOT NULL
                """,
                Boolean.class
        );

        assertThat(migrationApplied).isTrue();
        assertThat(tableExists).isTrue();
    }
}
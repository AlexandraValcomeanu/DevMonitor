package com.devmonitor;

import com.jayway.jsonpath.JsonPath;
import org.junit.jupiter.api.Test;
import org.springframework.boot.test.context.SpringBootTest;
import org.springframework.boot.test.web.server.LocalServerPort;

import java.net.URI;
import java.net.http.HttpClient;
import java.net.http.HttpRequest;
import java.net.http.HttpResponse;
import java.time.Duration;

import static org.assertj.core.api.Assertions.assertThat;

@SpringBootTest(webEnvironment = SpringBootTest.WebEnvironment.RANDOM_PORT)
class DevMonitorApplicationTests {

    @LocalServerPort
    private int port;

    private final HttpClient httpClient = HttpClient.newHttpClient();

    @Test
    void contextLoads() {
    }

    @Test
    void shouldReturnUpHealthStatus() throws Exception {
        HttpResponse<String> response = sendGetRequest("/actuator/health");

        assertThat(response.statusCode()).isEqualTo(200);

        String status = JsonPath.read(response.body(), "$.status");
        assertThat(status).isEqualTo("UP");
    }

    @Test
    void shouldReturnRunningSystemStatus() throws Exception {
        HttpResponse<String> response = sendGetRequest("/api/v1/system/status");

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

        return httpClient.send(request, HttpResponse.BodyHandlers.ofString());
    }
}
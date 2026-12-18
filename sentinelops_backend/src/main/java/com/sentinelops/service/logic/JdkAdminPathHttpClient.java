package com.sentinelops.service.logic;

import com.sentinelops.config.AppProperties;
import org.springframework.stereotype.Component;

import java.io.InputStream;
import java.net.URI;
import java.net.http.HttpClient;
import java.net.http.HttpRequest;
import java.net.http.HttpResponse;
import java.nio.charset.StandardCharsets;
import java.time.Duration;

/**
 * GET with hard limits, matching {@code JdkLoginHttpClient}: no redirects followed, a short timeout, and at
 * most 4 KiB of response body (only ever used to compare against the catch-all baseline in {@link
 * AdminPathProbe}, never stored or returned to a caller).
 */
@Component
public class JdkAdminPathHttpClient implements AdminPathHttpClient {

    private static final int MAX_BYTES = 4096;
    private final HttpClient client;
    private final Duration timeout;

    public JdkAdminPathHttpClient(AppProperties props) {
        this.timeout = Duration.ofSeconds(props.getVerification().getHttpTimeoutSeconds());
        this.client = HttpClient.newBuilder()
                .followRedirects(HttpClient.Redirect.NEVER)
                .connectTimeout(timeout)
                .build();
    }

    @Override
    public Response get(String url) throws Exception {
        HttpRequest req = HttpRequest.newBuilder(URI.create(url))
                .timeout(timeout)
                .header("User-Agent", "SentinelOps-AdminPathProbe/1.0")
                .GET()
                .build();
        HttpResponse<InputStream> res = client.send(req, HttpResponse.BodyHandlers.ofInputStream());
        try (InputStream in = res.body()) {
            byte[] buf = in.readNBytes(MAX_BYTES);
            String location = res.headers().firstValue("Location").orElse(null);
            return new Response(res.statusCode(), location, new String(buf, StandardCharsets.UTF_8));
        }
    }
}

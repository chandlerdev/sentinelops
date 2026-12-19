package com.sentinelops.service.logic;

import com.sentinelops.config.AppProperties;
import org.springframework.stereotype.Component;

import java.net.URI;
import java.net.http.HttpClient;
import java.net.http.HttpRequest;
import java.net.http.HttpResponse;
import java.nio.charset.StandardCharsets;
import java.time.Duration;
import java.util.List;
import java.util.Map;
import java.util.TreeMap;

/** No redirects, a short timeout, response body capped - a 3xx must be inspected by its own {@code
 *  Location} header, never silently followed, and response headers are lower-cased so callers can look
 *  them up case-insensitively regardless of how the server capitalised them on the wire. */
@Component
public class JdkWebAttackHttpClient implements WebAttackHttpClient {

    private static final int MAX_BYTES = 8192;
    private final HttpClient client;
    private final Duration timeout;

    public JdkWebAttackHttpClient(AppProperties props) {
        this.timeout = Duration.ofSeconds(props.getVerification().getHttpTimeoutSeconds());
        this.client = HttpClient.newBuilder()
                .followRedirects(HttpClient.Redirect.NEVER)
                .connectTimeout(timeout)
                .build();
    }

    @Override
    public Result send(String method, String url, String jsonBody, Map<String, String> extraHeaders) throws Exception {
        HttpRequest.Builder b = HttpRequest.newBuilder(URI.create(url))
                .timeout(timeout)
                .header("User-Agent", "SentinelOps-LogicProbe/1.0");
        if (extraHeaders != null) {
            extraHeaders.forEach(b::header);
        }

        String m = method == null || method.isBlank() ? "GET" : method.toUpperCase();
        if ("GET".equals(m) || "HEAD".equals(m)) {
            b.method(m, HttpRequest.BodyPublishers.noBody());
        } else if ("DELETE".equals(m) && (jsonBody == null || jsonBody.isBlank())) {
            b.method("DELETE", HttpRequest.BodyPublishers.noBody());
        } else {
            if (extraHeaders == null || !extraHeaders.containsKey("Content-Type")) {
                b.header("Content-Type", "application/json");
            }
            b.method(m, HttpRequest.BodyPublishers.ofString(jsonBody == null ? "{}" : jsonBody, StandardCharsets.UTF_8));
        }

        HttpResponse<byte[]> res = client.send(b.build(), HttpResponse.BodyHandlers.ofByteArray());

        Map<String, List<String>> lower = new TreeMap<>();
        res.headers().map().forEach((name, values) -> lower.put(name.toLowerCase(), values));

        byte[] raw = res.body() == null ? new byte[0] : res.body();
        int len = Math.min(raw.length, MAX_BYTES);
        return new Result(res.statusCode(), lower, new String(raw, 0, len, StandardCharsets.UTF_8));
    }
}

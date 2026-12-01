package com.sentinelops.service.logic;

import com.sentinelops.config.AppProperties;
import org.springframework.stereotype.Component;

import java.net.URI;
import java.net.http.HttpClient;
import java.net.http.HttpRequest;
import java.net.http.HttpResponse;
import java.nio.charset.StandardCharsets;
import java.time.Duration;

/** No redirects, a short timeout; the response body is capped so a huge page can't be read into memory. */
@Component
public class JdkOtpHttpClient implements OtpHttpClient {

    private static final int MAX_BYTES = 8192;
    private final HttpClient client;
    private final Duration timeout;

    public JdkOtpHttpClient(AppProperties props) {
        this.timeout = Duration.ofSeconds(props.getVerification().getHttpTimeoutSeconds());
        this.client = HttpClient.newBuilder()
                .followRedirects(HttpClient.Redirect.NEVER)
                .connectTimeout(timeout)
                .build();
    }

    @Override
    public Result send(String method, String url, String jsonBody, String headerName, String headerValue) throws Exception {
        HttpRequest.Builder b = HttpRequest.newBuilder(URI.create(url))
                .timeout(timeout)
                .header("User-Agent", "SentinelOps-LogicProbe/1.0");
        if (headerName != null && headerValue != null) b.header(headerName, headerValue);

        String m = method == null ? "POST" : method.toUpperCase();
        if ("GET".equals(m)) {
            b.GET();
        } else if ("DELETE".equals(m)) {
            b.method("DELETE", jsonBody == null || jsonBody.isBlank()
                    ? HttpRequest.BodyPublishers.noBody()
                    : HttpRequest.BodyPublishers.ofString(jsonBody, StandardCharsets.UTF_8));
            if (jsonBody != null && !jsonBody.isBlank()) b.header("Content-Type", "application/json");
        } else {
            b.header("Content-Type", "application/json");
            b.method("PUT".equals(m) ? "PUT" : "POST",
                    HttpRequest.BodyPublishers.ofString(jsonBody == null ? "{}" : jsonBody, StandardCharsets.UTF_8));
        }

        HttpResponse<byte[]> res = client.send(b.build(), HttpResponse.BodyHandlers.ofByteArray());
        byte[] raw = res.body() == null ? new byte[0] : res.body();
        int len = Math.min(raw.length, MAX_BYTES);
        return new Result(res.statusCode(), new String(raw, 0, len, StandardCharsets.UTF_8));
    }
}

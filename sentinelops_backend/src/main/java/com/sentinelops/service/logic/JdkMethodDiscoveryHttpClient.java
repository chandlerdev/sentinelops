package com.sentinelops.service.logic;

import com.sentinelops.config.AppProperties;
import org.springframework.stereotype.Component;

import java.net.URI;
import java.net.http.HttpClient;
import java.net.http.HttpRequest;
import java.net.http.HttpResponse;
import java.time.Duration;

/** No redirects, a short timeout, and the response body is discarded - only the status and the {@code
 *  Allow} header matter for method discovery. */
@Component
public class JdkMethodDiscoveryHttpClient implements MethodDiscoveryHttpClient {

    private final HttpClient client;
    private final Duration timeout;

    public JdkMethodDiscoveryHttpClient(AppProperties props) {
        this.timeout = Duration.ofSeconds(props.getVerification().getHttpTimeoutSeconds());
        this.client = HttpClient.newBuilder()
                .followRedirects(HttpClient.Redirect.NEVER)
                .connectTimeout(timeout)
                .build();
    }

    @Override
    public Result options(String url) throws Exception {
        HttpRequest req = HttpRequest.newBuilder(URI.create(url))
                .timeout(timeout)
                .header("User-Agent", "SentinelOps-LogicProbe/1.0")
                .method("OPTIONS", HttpRequest.BodyPublishers.noBody())
                .build();
        HttpResponse<Void> res = client.send(req, HttpResponse.BodyHandlers.discarding());
        String allow = res.headers().firstValue("Allow")
                .or(() -> res.headers().firstValue("Access-Control-Allow-Methods"))
                .orElse(null);
        return new Result(res.statusCode(), allow);
    }
}

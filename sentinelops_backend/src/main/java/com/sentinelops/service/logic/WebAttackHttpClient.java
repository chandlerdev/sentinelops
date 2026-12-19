package com.sentinelops.service.logic;

import java.util.List;
import java.util.Map;

/** Sends one request with caller-chosen extra headers and returns the status, every response header
 *  (case-insensitive, multi-valued - needed to read things like {@code Access-Control-Allow-Origin},
 *  {@code X-Frame-Options}, {@code Location} or an injected header), and a size-capped response body. */
public interface WebAttackHttpClient {

    record Result(int status, Map<String, List<String>> headers, String body) {
        public String header(String name) {
            List<String> v = headers.get(name.toLowerCase());
            return v == null || v.isEmpty() ? null : v.get(0);
        }
    }

    Result send(String method, String url, String jsonBody, Map<String, String> extraHeaders) throws Exception;
}

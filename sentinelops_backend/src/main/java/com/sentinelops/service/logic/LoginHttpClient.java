package com.sentinelops.service.logic;

import java.util.List;
import java.util.Map;

/** Sends one login POST (faked in tests). The caller must validate the host/addresses BEFORE calling this. */
public interface LoginHttpClient {

    record Response(int status, Map<String, List<String>> headers, String body) {}

    /** POSTs {@code jsonBody} as JSON to {@code url}. Never follows redirects. */
    default Response post(String url, String jsonBody) throws Exception {
        return post(url, jsonBody, Map.of());
    }

    /** Same as {@link #post(String, String)} but with extra request headers (e.g. a Cookie carried over
     *  from a previous step of a multi-step login). */
    Response post(String url, String jsonBody, Map<String, String> extraHeaders) throws Exception;
}

package com.sentinelops.service.logic;

/**
 * Sends a single HTTP OPTIONS request - a method the HTTP spec defines as safe/metadata-only, so a
 * server that follows the spec never runs the endpoint's own business logic for it - and reports which
 * methods the server says it accepts via the {@code Allow} response header.
 */
public interface MethodDiscoveryHttpClient {

    /** {@code allowHeader} is the raw {@code Allow} (or, failing that, {@code Access-Control-Allow-Methods})
     *  header value, or null if the server returned neither. */
    record Result(int status, String allowHeader) {}

    Result options(String url) throws Exception;
}

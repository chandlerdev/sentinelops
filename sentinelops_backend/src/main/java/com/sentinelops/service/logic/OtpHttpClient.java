package com.sentinelops.service.logic;

/** Sends one GET/POST/PUT and returns the status and a size-capped snippet of the response body. */
public interface OtpHttpClient {

    record Result(int status, String body) {}

    Result send(String method, String url, String jsonBody, String headerName, String headerValue) throws Exception;
}

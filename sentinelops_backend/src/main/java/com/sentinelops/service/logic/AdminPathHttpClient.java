package com.sentinelops.service.logic;

/** Sends one read-only GET (faked in tests). Never POST/PUT/DELETE - this never exercises a route's own
 *  business logic, only asks whether something answers at the path. */
public interface AdminPathHttpClient {

    record Response(int status, String location, String body) {}

    /** GETs {@code url}. Never follows redirects, so a 3xx is reported as-is instead of silently chasing it. */
    Response get(String url) throws Exception;
}

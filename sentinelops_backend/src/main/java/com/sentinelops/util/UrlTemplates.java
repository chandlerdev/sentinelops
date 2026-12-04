package com.sentinelops.util;

/**
 * Replaces exactly one occurrence of a resource id's own path segment with "{id}" — the one safe way
 * this platform turns an observed URL into an IDOR probe's url template. Shared by
 * {@code EndpointInventoryService} (auto-suggest from a recon-discovered endpoint) and
 * {@code BusinessFlowRunService} (auto cross-check from a guided flow's captured order-detail endpoint).
 */
public final class UrlTemplates {
    private UrlTemplates() {}

    public static String buildIdTemplate(String url, String idSegment) {
        if (url == null || idSegment == null || idSegment.isBlank()) return null;
        String withSlash = "/" + idSegment;
        if (countOccurrences(url, withSlash) != 1) return null;
        String template = url.replace(withSlash, "/{id}");
        return countOccurrences(template, "{id}") == 1 ? template : null;
    }

    private static int countOccurrences(String haystack, String needle) {
        int count = 0, idx = 0;
        while ((idx = haystack.indexOf(needle, idx)) != -1) { count++; idx += needle.length(); }
        return count;
    }
}

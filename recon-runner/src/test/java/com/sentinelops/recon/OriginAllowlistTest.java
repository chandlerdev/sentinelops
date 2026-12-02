package com.sentinelops.recon;

import org.junit.jupiter.api.Test;

import java.util.List;

import static org.junit.jupiter.api.Assertions.*;

class OriginAllowlistTest {

    @Test
    void sameOriginUrlsAreAllowed() {
        assertTrue(OriginAllowlist.isAllowedOrigin("https://app.example.com/orders/1",
                List.of("https://app.example.com")));
    }

    @Test
    void differentHostIsNeverAllowed() {
        assertFalse(OriginAllowlist.isAllowedOrigin("https://evil.example.org/orders/1",
                List.of("https://app.example.com")));
    }

    @Test
    void differentSchemeOrPortIsNotTheSameOrigin() {
        assertFalse(OriginAllowlist.isAllowedOrigin("http://app.example.com/", List.of("https://app.example.com")));
        assertFalse(OriginAllowlist.isAllowedOrigin("https://app.example.com:8443/", List.of("https://app.example.com")));
    }

    @Test
    void blankOrUnparsableUrlsAreNeverAllowed() {
        assertFalse(OriginAllowlist.isAllowedOrigin("", List.of("https://app.example.com")));
        assertFalse(OriginAllowlist.isAllowedOrigin("not a url", List.of("https://app.example.com")));
        assertFalse(OriginAllowlist.isAllowedOrigin(null, List.of("https://app.example.com")));
    }

    @Test
    void resolveHandlesRelativeLinksAndDropsNonHttpSchemes() {
        assertEquals("https://app.example.com/orders/2",
                OriginAllowlist.resolve("https://app.example.com/orders/1", "/orders/2"));
        assertNull(OriginAllowlist.resolve("https://app.example.com/orders/1", "javascript:void(0)"));
        assertNull(OriginAllowlist.resolve("https://app.example.com/orders/1", "mailto:a@b.com"));
        assertNull(OriginAllowlist.resolve("https://app.example.com/orders/1", "#section"));
    }

    @Test
    void resolveDropsTheFragmentButKeepsTheQuery() {
        assertEquals("https://app.example.com/search?q=1",
                OriginAllowlist.resolve("https://app.example.com/", "/search?q=1#results"));
    }
}

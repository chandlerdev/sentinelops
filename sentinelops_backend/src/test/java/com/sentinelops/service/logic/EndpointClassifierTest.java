package com.sentinelops.service.logic;

import org.junit.jupiter.api.Test;

import static org.junit.jupiter.api.Assertions.*;

class EndpointClassifierTest {

    private final EndpointClassifier classifier = new EndpointClassifier();

    @Test
    void aSessionScopedEndpointWithNoIdInTheUrlIsNeverResourceBasedEvenWhenAuthenticated() {
        // The exact false positive the spec forbids: GET /api/v1/cart is scoped purely by the auth token,
        // not by an id in the URL, so there is nothing to swap for an IDOR check.
        var r = classifier.classify("GET", "https://zmartrestpro.desss-portfolio.com/api/v1/cart", true);
        assertFalse(r.resourceBased());
        assertNull(r.resourceIdSegment());
        assertFalse(r.stateChanging());
    }

    @Test
    void aNumericPathSegmentOnAnUnauthenticatedCallIsNotResourceBased() {
        // A public page with a numeric id (e.g. a blog post) isn't an ownership question.
        var r = classifier.classify("GET", "https://example.com/posts/42", false);
        assertFalse(r.resourceBased());
    }

    @Test
    void aNumericPathSegmentOnAnAuthenticatedCallIsResourceBased() {
        var r = classifier.classify("GET", "https://zmartrestpro.desss-portfolio.com/api/v1/orders/123", true);
        assertTrue(r.resourceBased());
        assertEquals("123", r.resourceIdSegment());
        assertEquals("id=123", r.pathParamsSummary());
    }

    @Test
    void aUuidShapedPathSegmentOnAnAuthenticatedCallIsResourceBased() {
        var r = classifier.classify("GET",
                "https://example.com/api/v1/bookings/550e8400-e29b-41d4-a716-446655440000", true);
        assertTrue(r.resourceBased());
        assertEquals("550e8400-e29b-41d4-a716-446655440000", r.resourceIdSegment());
    }

    @Test
    void aNonNumericSlugPrecededByAKnownCollectionNounIsResourceBased() {
        var r = classifier.classify("GET", "https://example.com/api/v1/addresses/home-address-1", true);
        assertTrue(r.resourceBased());
        assertEquals("home-address-1", r.resourceIdSegment());
    }

    @Test
    void aNonNumericSlugWithNoKnownCollectionNounIsNotResourceBased() {
        var r = classifier.classify("GET", "https://example.com/api/v1/profile/me", true);
        assertFalse(r.resourceBased());
    }

    @Test
    void writeMethodsAreStateChangingRegardlessOfResourceShape() {
        assertTrue(classifier.classify("POST", "https://example.com/api/v1/cart", true).stateChanging());
        assertTrue(classifier.classify("PUT", "https://example.com/api/v1/orders/1", true).stateChanging());
        assertTrue(classifier.classify("PATCH", "https://example.com/api/v1/orders/1", true).stateChanging());
        assertTrue(classifier.classify("DELETE", "https://example.com/api/v1/orders/1", true).stateChanging());
        assertFalse(classifier.classify("GET", "https://example.com/api/v1/orders/1", true).stateChanging());
    }
}

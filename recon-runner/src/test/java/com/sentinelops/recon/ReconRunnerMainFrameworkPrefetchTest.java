package com.sentinelops.recon;

import org.junit.jupiter.api.Test;

import static org.junit.jupiter.api.Assertions.*;

/**
 * {@link ReconRunnerMain#isFrameworkPagePrefetch} guards against a real false positive seen on a live
 * engagement: a Next.js app's client-side router prefetches route segments via a plain {@code fetch()}
 * call carrying the same Authorization/Cookie the browser sends everywhere else, so public pages like
 * the homepage, "/menu" and "/reserve" were being captured as "authenticated API endpoints" and then
 * flagged CRITICAL by the no-session auth-bypass check for being reachable without a session - even
 * though they are ordinary public pages that never required one.
 */
class ReconRunnerMainFrameworkPrefetchTest {

    @Test
    void aNextJsRscPrefetchIsRecognised() {
        assertTrue(ReconRunnerMain.isFrameworkPagePrefetch("https://example.com/menu?_rsc=abc123"));
        assertTrue(ReconRunnerMain.isFrameworkPagePrefetch("https://example.com/?_rsc=xyz"));
        assertTrue(ReconRunnerMain.isFrameworkPagePrefetch("https://example.com/reserve?category=1&_rsc=xyz"));
    }

    @Test
    void aRealApiCallIsNotMistakenForAPrefetch() {
        assertFalse(ReconRunnerMain.isFrameworkPagePrefetch("https://example.com/api/v1/orders/mine/61"));
        assertFalse(ReconRunnerMain.isFrameworkPagePrefetch("https://example.com/api/v1/cart"));
    }

    @Test
    void aQueryParamThatOnlyContainsRscAsASubstringIsNotMistaken() {
        assertFalse(ReconRunnerMain.isFrameworkPagePrefetch("https://example.com/search?query=_rscue_dog"));
    }

    @Test
    void noQueryStringAtAllIsNotAPrefetch() {
        assertFalse(ReconRunnerMain.isFrameworkPagePrefetch("https://example.com/api/v1/config"));
    }
}

package com.sentinelops.recon;

import com.sentinelops.recon.ReconRunnerMain.HiddenLinkFinding;
import org.junit.jupiter.api.Test;

import java.util.List;

import static org.junit.jupiter.api.Assertions.*;

/**
 * {@link ReconRunnerMain#extractHiddenOnlyLinks} is the pure (no-browser) half of the hidden-content
 * disclosure check, modeled on a real pentest finding: a login page's source contained hidden
 * {@code <table>} markup linking to other customers' admin URLs that never appeared anywhere visible
 * on the rendered page.
 */
class ReconRunnerMainHiddenLinksTest {

    private static final List<String> ORIGIN = List.of("https://app.example.com");

    @Test
    void aHiddenLinkNotPresentAnywhereVisibleIsFlagged() {
        List<HiddenLinkFinding> found = ReconRunnerMain.extractHiddenOnlyLinks(
                "https://app.example.com/login",
                List.of("/admin/customers/other-tenant/secret"),
                List.of("/forgot-password", "/contact"),
                ORIGIN);

        assertEquals(1, found.size());
        assertEquals("https://app.example.com/login", found.get(0).pageUrl);
        assertEquals("https://app.example.com/admin/customers/other-tenant/secret", found.get(0).hiddenUrl);
    }

    @Test
    void aHiddenLinkThatAlsoAppearsSomewhereVisibleIsNotFlagged() {
        List<HiddenLinkFinding> found = ReconRunnerMain.extractHiddenOnlyLinks(
                "https://app.example.com/login",
                List.of("/contact"),
                List.of("/contact", "/forgot-password"),
                ORIGIN);

        assertTrue(found.isEmpty());
    }

    @Test
    void offOriginAndFragmentOnlyHiddenLinksAreIgnored() {
        List<HiddenLinkFinding> found = ReconRunnerMain.extractHiddenOnlyLinks(
                "https://app.example.com/login",
                List.of("https://evil.example.org/phish", "#section", "javascript:void(0)"),
                List.of(),
                ORIGIN);

        assertTrue(found.isEmpty());
    }

    @Test
    void duplicateHiddenLinksAreCountedOnceAndTheResultIsCappedAtFive() {
        List<String> hidden = List.of(
                "/hidden/1", "/hidden/1", "/hidden/2", "/hidden/3", "/hidden/4", "/hidden/5", "/hidden/6");

        List<HiddenLinkFinding> found = ReconRunnerMain.extractHiddenOnlyLinks(
                "https://app.example.com/login", hidden, List.of(), ORIGIN);

        assertEquals(5, found.size());
    }

    @Test
    void noHiddenLinksMeansNoFindings() {
        assertTrue(ReconRunnerMain.extractHiddenOnlyLinks(
                "https://app.example.com/login", List.of(), List.of("/contact"), ORIGIN).isEmpty());
    }
}

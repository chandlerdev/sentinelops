package com.sentinelops.service.logic;

import org.springframework.stereotype.Component;

import java.net.URI;
import java.util.Locale;
import java.util.Set;
import java.util.regex.Pattern;

/**
 * Classifies one recon-discovered endpoint for the API inventory (see EndpointInventoryService):
 * read-only vs state-changing (by HTTP method), and whether it's a resource-based endpoint worth
 * suggesting as an IDOR candidate.
 *
 * <p>An endpoint is marked resource-based only when it was observed on an AUTHENTICATED call AND its URL
 * has a real id-shaped path segment (numeric, UUID, or a slug immediately preceded by a known collection
 * noun). A bare numeric path segment on an unauthenticated call is never enough on its own — e.g. a public
 * blog post at "/posts/42" isn't an ownership question — and a session-scoped endpoint with no id segment
 * at all (e.g. "GET /api/v1/cart", which returns "whichever account this token belongs to" with nothing
 * to swap in the URL) is never misclassified as IDOR-testable just because it's authenticated.
 */
@Component
public class EndpointClassifier {

    private static final Set<String> STATE_CHANGING_METHODS = Set.of("POST", "PUT", "PATCH", "DELETE");

    private static final Pattern NUMERIC = Pattern.compile("^\\d+$");
    private static final Pattern UUID_SHAPE = Pattern.compile(
            "^[0-9a-fA-F]{8}-[0-9a-fA-F]{4}-[0-9a-fA-F]{4}-[0-9a-fA-F]{4}-[0-9a-fA-F]{12}$");
    private static final Set<String> COLLECTION_NOUNS = Set.of(
            "orders", "order", "bookings", "booking", "addresses", "address", "reviews", "review",
            "items", "item", "invoices", "invoice", "payments", "payment", "cards", "card",
            "reservations", "reservation", "accounts", "account", "profiles", "profile",
            "tickets", "ticket", "appointments", "appointment", "subscriptions", "subscription",
            "carts", "wishlists", "wishlist", "coupons", "coupon", "documents", "document", "files", "file");

    /** "Myself" keywords (e.g. "/profile/me") are never an id, even right after a collection noun. */
    private static final Set<String> SELF_REFERENCE_WORDS = Set.of("me", "mine", "my", "self", "current");

    public record Result(boolean stateChanging, boolean resourceBased, String resourceIdSegment) {
        public String pathParamsSummary() {
            return resourceIdSegment == null ? null : "id=" + resourceIdSegment;
        }
    }

    public Result classify(String method, String url, boolean authIndicator) {
        boolean stateChanging = STATE_CHANGING_METHODS.contains(method == null ? "" : method.toUpperCase(Locale.ROOT));
        if (!authIndicator || url == null || url.isBlank()) {
            return new Result(stateChanging, false, null);
        }

        String path;
        try {
            path = URI.create(url).getPath();
        } catch (Exception ex) {
            return new Result(stateChanging, false, null);
        }
        if (path == null || path.isBlank()) return new Result(stateChanging, false, null);

        String[] parts = path.split("/");
        for (int i = parts.length - 1; i >= 0; i--) {
            String seg = parts[i];
            if (seg.isBlank()) continue;
            if (NUMERIC.matcher(seg).matches() || UUID_SHAPE.matcher(seg).matches()) {
                return new Result(stateChanging, true, seg);
            }
            if (SELF_REFERENCE_WORDS.contains(seg.toLowerCase(Locale.ROOT))) {
                continue;
            }
            if (i > 0 && COLLECTION_NOUNS.contains(parts[i - 1].toLowerCase(Locale.ROOT))) {
                return new Result(stateChanging, true, seg);
            }
        }
        return new Result(stateChanging, false, null);
    }
}

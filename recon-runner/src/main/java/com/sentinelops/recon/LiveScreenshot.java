package com.sentinelops.recon;

import com.microsoft.playwright.Page;
import com.microsoft.playwright.options.ScreenshotType;

import java.nio.charset.StandardCharsets;
import java.nio.file.Files;
import java.nio.file.Path;
import java.nio.file.StandardCopyOption;

/**
 * Cheap, ephemeral "watch the browser live" preview shared by every browser-driven runner in this module
 * (the read-only recon crawl's page-navigation loop and the guided business-flow runner's per-step loop).
 * After each meaningful action, overwrites a SINGLE {@code live.jpg} (low-quality JPEG, viewport-sized) in
 * the container's shared output dir, then bumps a sibling {@code live.seq} counter so a poller can tell a
 * fresh frame actually landed without ever reading a half-written image — the frame is written to a temp
 * file and renamed into place BEFORE the seq file is touched, so a reader never sees a torn write.
 * <p>
 * This is a pure observational side effect, exactly like the existing network-capture hooks: it never
 * affects navigation, clicking, or the {@link OriginAllowlist} / "only ever the login form, or only ever
 * the recipe's own steps" rules - it just happens to capture whatever is already on screen. Frames are
 * NEVER accumulated; each capture overwrites the last one, so the output dir's size never grows with how
 * long a run takes, and no history of frames is ever kept. Throttled to roughly once every ~800ms so a
 * fast crawl spends its time crawling, not screenshotting.
 */
public final class LiveScreenshot {

    private static final long MIN_INTERVAL_MS = 800;
    private static final String FRAME_FILE = "live.jpg";
    private static final String SEQ_FILE = "live.seq";
    private static final String TMP_SUFFIX = ".tmp";
    private static final int JPEG_QUALITY = 50;

    private final Path outDir;
    private volatile long lastCaptureAtMs = 0L;
    private long seq = 0L;

    public LiveScreenshot(Path outDir) {
        this.outDir = outDir;
    }

    /** Best-effort: a screenshot failure (e.g. the page is mid-navigation) never fails the run itself. */
    public void capture(Page page) {
        long now = System.currentTimeMillis();
        if (now - lastCaptureAtMs < MIN_INTERVAL_MS) return;
        lastCaptureAtMs = now;
        try {
            byte[] jpeg = page.screenshot(new Page.ScreenshotOptions()
                    .setType(ScreenshotType.JPEG)
                    .setQuality(JPEG_QUALITY));
            Path tmp = outDir.resolve(FRAME_FILE + TMP_SUFFIX);
            Files.write(tmp, jpeg);
            Files.move(tmp, outDir.resolve(FRAME_FILE), StandardCopyOption.REPLACE_EXISTING);
            // live.jpg is fully on disk (the rename above is the commit point) - only now bump the seq file,
            // so a poller that sees a new seq is guaranteed to find a complete image behind it.
            Files.writeString(outDir.resolve(SEQ_FILE), Long.toString(++seq), StandardCharsets.UTF_8);
        } catch (Exception ignored) {
            // best effort - a live preview frame never fails the run
        }
    }
}

package com.sentinelops.recon;

import com.microsoft.playwright.Page;
import org.junit.jupiter.api.Test;
import org.junit.jupiter.api.io.TempDir;

import java.nio.file.Files;
import java.nio.file.Path;

import static org.junit.jupiter.api.Assertions.*;
import static org.mockito.ArgumentMatchers.any;
import static org.mockito.Mockito.mock;
import static org.mockito.Mockito.times;
import static org.mockito.Mockito.verify;
import static org.mockito.Mockito.when;

/**
 * {@link LiveScreenshot}'s own write-then-rename/throttle/overwrite logic — the only non-trivial behavior
 * in the "watch it live" slideshow feature that doesn't need a real browser or Docker container to
 * exercise (the capture call site inside {@code ReconRunnerMain}/{@code FlowRunnerMain} does).
 */
class LiveScreenshotTest {

    @Test
    void firstCaptureWritesTheFrameAndBumpsTheSeqFile(@TempDir Path dir) throws Exception {
        Page page = mock(Page.class);
        when(page.screenshot(any(Page.ScreenshotOptions.class))).thenReturn(new byte[] { 1, 2, 3 });

        new LiveScreenshot(dir).capture(page);

        assertArrayEquals(new byte[] { 1, 2, 3 }, Files.readAllBytes(dir.resolve("live.jpg")));
        assertEquals("1", Files.readString(dir.resolve("live.seq")));
        assertFalse(Files.exists(dir.resolve("live.jpg.tmp")), "the temp file must be renamed away, never left behind");
    }

    @Test
    void aSecondCaptureWithinTheThrottleWindowIsSkipped(@TempDir Path dir) throws Exception {
        Page page = mock(Page.class);
        when(page.screenshot(any(Page.ScreenshotOptions.class))).thenReturn(new byte[] { 1 });

        LiveScreenshot shot = new LiveScreenshot(dir);
        shot.capture(page);
        shot.capture(page); // immediately after - well within the ~800ms throttle

        verify(page, times(1)).screenshot(any(Page.ScreenshotOptions.class));
        assertEquals("1", Files.readString(dir.resolve("live.seq")));
    }

    @Test
    void eachCaptureOverwritesTheSameFrameFileRatherThanAccumulating(@TempDir Path dir) throws Exception {
        Page page = mock(Page.class);
        when(page.screenshot(any(Page.ScreenshotOptions.class))).thenReturn(new byte[] { 9, 9 });
        LiveScreenshot shot = new LiveScreenshot(dir);
        shot.capture(page);

        Thread.sleep(850); // past the throttle window, so the next capture is not skipped
        when(page.screenshot(any(Page.ScreenshotOptions.class))).thenReturn(new byte[] { 7 });
        shot.capture(page);

        try (var files = Files.list(dir)) {
            long frameFiles = files.filter(p -> p.getFileName().toString().equals("live.jpg")).count();
            assertEquals(1, frameFiles, "exactly one live.jpg must exist, never a history of frames");
        }
        assertArrayEquals(new byte[] { 7 }, Files.readAllBytes(dir.resolve("live.jpg")));
        assertEquals("2", Files.readString(dir.resolve("live.seq")));
    }
}

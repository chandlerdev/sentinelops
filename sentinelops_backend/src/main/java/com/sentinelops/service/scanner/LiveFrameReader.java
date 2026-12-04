package com.sentinelops.service.scanner;

import java.io.IOException;
import java.nio.file.Files;
import java.nio.file.Path;

/**
 * Reads the single current frame of a browser-driven tool's "live preview" (see the recon-runner module's
 * {@code LiveScreenshot}) straight off the shared work dir a worker already knows about ({@code workDir}
 * on {@code ReconCrawl}/{@code BusinessFlowRun}). The frame is never duplicated into the database - it
 * lives only as {@code live.jpg} on disk, for exactly as long as the run's own work dir exists, and is
 * overwritten in place rather than accumulated. Reading the file directly (without consulting the sibling
 * {@code live.seq} counter the runner also writes) is safe: the runner writes each frame to a temp file
 * and renames it into place, and a rename on the same filesystem is atomic, so a reader here only ever
 * sees either the previous complete frame or the new complete one, never a torn write.
 */
public final class LiveFrameReader {

    private static final String FRAME_FILE = "live.jpg";

    private LiveFrameReader() {}

    /** Returns the current frame's raw JPEG bytes, or {@code null} if the work dir has none yet (e.g. the
     *  run just started, or hasn't reached a point where the tool takes a screenshot), or the work dir
     *  itself is unknown/unreadable. Best-effort: never throws. */
    public static byte[] readLatestFrame(String workDir) {
        if (workDir == null || workDir.isBlank()) return null;
        try {
            Path frame = Path.of(workDir).resolve(FRAME_FILE);
            if (!Files.isRegularFile(frame)) return null;
            byte[] bytes = Files.readAllBytes(frame);
            return bytes.length == 0 ? null : bytes;
        } catch (IOException | RuntimeException ex) {
            return null;
        }
    }
}

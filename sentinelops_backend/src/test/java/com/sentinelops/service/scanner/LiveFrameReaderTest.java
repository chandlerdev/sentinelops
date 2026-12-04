package com.sentinelops.service.scanner;

import org.junit.jupiter.api.Test;
import org.junit.jupiter.api.io.TempDir;

import java.nio.file.Files;
import java.nio.file.Path;

import static org.junit.jupiter.api.Assertions.*;

class LiveFrameReaderTest {

    @Test
    void readsTheFrameWhenPresent(@TempDir Path dir) throws Exception {
        Files.write(dir.resolve("live.jpg"), new byte[] { 1, 2, 3 });
        assertArrayEquals(new byte[] { 1, 2, 3 }, LiveFrameReader.readLatestFrame(dir.toString()));
    }

    @Test
    void returnsNullWhenNoFrameFileExistsYet(@TempDir Path dir) {
        assertNull(LiveFrameReader.readLatestFrame(dir.toString()));
    }

    @Test
    void returnsNullWhenTheFrameFileIsEmpty(@TempDir Path dir) throws Exception {
        Files.write(dir.resolve("live.jpg"), new byte[0]);
        assertNull(LiveFrameReader.readLatestFrame(dir.toString()));
    }

    @Test
    void returnsNullForABlankOrNullWorkDir() {
        assertNull(LiveFrameReader.readLatestFrame(null));
        assertNull(LiveFrameReader.readLatestFrame(""));
        assertNull(LiveFrameReader.readLatestFrame("   "));
    }

    @Test
    void returnsNullForANonExistentWorkDir() {
        assertNull(LiveFrameReader.readLatestFrame("/no/such/dir/at/all"));
    }
}

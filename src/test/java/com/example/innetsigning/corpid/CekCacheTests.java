package com.example.innetsigning.corpid;

import static org.junit.jupiter.api.Assertions.assertFalse;
import static org.junit.jupiter.api.Assertions.assertTrue;

import java.time.Clock;
import java.time.Instant;
import java.time.ZoneOffset;

import org.junit.jupiter.api.Test;

class CekCacheTests {

    @Test
    void evictsCekAtIssueAtPlusExpiresIn() {
        Instant now = Instant.parse("2026-08-13T12:00:00Z");
        CekCache cache = new CekCache(Clock.fixed(now, ZoneOffset.UTC));
        cache.store(new byte[32], now.minusSeconds(30).toEpochMilli(), 60_000);

        assertTrue(cache.hasValidKey());
        assertTrue(cache.snapshot().expiresAt().equals(now.plusSeconds(30)));
    }

    @Test
    void clearRemovesCekAfterRevocation() {
        Instant now = Instant.parse("2026-08-13T12:00:00Z");
        CekCache cache = new CekCache(Clock.fixed(now, ZoneOffset.UTC));
        cache.store(new byte[32], now.toEpochMilli(), 60_000);

        cache.clear();

        assertFalse(cache.hasValidKey());
        assertFalse(cache.validKeyCopy().isPresent());
    }
}

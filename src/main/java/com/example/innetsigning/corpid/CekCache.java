package com.example.innetsigning.corpid;

import java.time.Clock;
import java.time.Instant;
import java.util.Arrays;
import java.util.Optional;

import org.springframework.stereotype.Component;

/** In-memory CEK cache. CEK bytes are never exposed through a controller, logger, or status object. */
@Component
public class CekCache {

    private final Clock clock;
    private byte[] cek;
    private Instant issuedAt;
    private Instant expiresAt;

    public CekCache() {
        this(Clock.systemUTC());
    }

    CekCache(Clock clock) {
        this.clock = clock;
    }

    public synchronized void store(byte[] decryptedCek, long issueAtMillis, long expiresInMillis) {
        if (decryptedCek == null || decryptedCek.length != 32) {
            throw new IllegalArgumentException("Only a 32-byte AES-256 CEK can be cached.");
        }
        if (expiresInMillis <= 0) {
            throw new IllegalArgumentException("CorpID CEK expiresIn must be a positive duration in milliseconds.");
        }

        Instant issue = Instant.ofEpochMilli(issueAtMillis);
        Instant expiry;
        try {
            expiry = issue.plusMillis(expiresInMillis);
        } catch (ArithmeticException e) {
            throw new IllegalArgumentException("CorpID CEK expiry overflows Instant.", e);
        }
        if (!expiry.isAfter(clock.instant())) {
            throw new IllegalArgumentException("CorpID returned an already-expired CEK.");
        }

        clear();
        cek = Arrays.copyOf(decryptedCek, decryptedCek.length);
        issuedAt = issue;
        expiresAt = expiry;
    }

    public synchronized Optional<byte[]> validKeyCopy() {
        evictExpired();
        return cek == null ? Optional.empty() : Optional.of(Arrays.copyOf(cek, cek.length));
    }

    public synchronized boolean hasValidKey() {
        evictExpired();
        return cek != null;
    }

    public synchronized Snapshot snapshot() {
        evictExpired();
        return new Snapshot(cek != null, issuedAt, expiresAt);
    }

    public synchronized void clear() {
        if (cek != null) {
            Arrays.fill(cek, (byte) 0);
        }
        cek = null;
        issuedAt = null;
        expiresAt = null;
    }

    private void evictExpired() {
        if (expiresAt != null && !clock.instant().isBefore(expiresAt)) {
            clear();
        }
    }

    public record Snapshot(boolean valid, Instant issuedAt, Instant expiresAt) {
    }
}

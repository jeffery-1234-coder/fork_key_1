package com.example.innetsigning.corpid;

import java.time.Instant;

import org.springframework.stereotype.Component;

@Component
public class CorpIdConnectivityStatus {

    private volatile Snapshot snapshot = new Snapshot(
        "NOT_TESTED",
        "The CorpID connectivity test has not run yet.",
        null,
        null,
        null,
        null,
        false,
        false,
        null
    );

    public void recordCekReady(CorpIdKeyResponse response, CekCache.Snapshot cek) {
        snapshot = new Snapshot(
            "READY",
            "CorpID CEK was decrypted, validated as AES-256, and cached until its calculated expiry.",
            200,
            response.code(),
            response.msg(),
            response.txID(),
            true,
            cek.valid(),
            cek.expiresAt()
        );
    }

    public void recordCekUnavailable(CorpIdKeyResponse response, String message) {
        snapshot = new Snapshot(
            "CEK_UNAVAILABLE",
            message,
            200,
            response.code(),
            response.msg(),
            response.txID(),
            false,
            false,
            null
        );
    }

    public void recordFailure(String message) {
        snapshot = new Snapshot("FAILED", message, null, null, null, null, false, false, null);
    }

    public Snapshot snapshot() {
        return snapshot;
    }

    public record Snapshot(
        String status,
        String message,
        Integer corpidHttpStatus,
        String corpidCode,
        String corpidMessage,
        String transactionId,
        boolean cekDecrypted,
        boolean cekValid,
        Instant cekExpiresAt
    ) {
    }
}

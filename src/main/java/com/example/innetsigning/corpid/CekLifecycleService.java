package com.example.innetsigning.corpid;

import java.util.Arrays;

import org.springframework.http.HttpStatus;
import org.springframework.stereotype.Service;
import org.springframework.web.server.ResponseStatusException;

/** Obtains, validates, caches, refreshes, and revokes the CorpID CEK. */
@Service
public class CekLifecycleService {

    private final CorpIdService corpIdService;
    private final CekDecrypter cekDecrypter;
    private final CekCache cekCache;

    public CekLifecycleService(CorpIdService corpIdService, CekDecrypter cekDecrypter, CekCache cekCache) {
        this.corpIdService = corpIdService;
        this.cekDecrypter = cekDecrypter;
        this.cekCache = cekCache;
    }

    public synchronized Acquisition ensureValidCek() {
        if (cekCache.hasValidKey()) {
            return new Acquisition(null, cekCache.snapshot(), false);
        }
        return requestFreshCek();
    }

    public synchronized Acquisition requestFreshCek() {
        CorpIdKeyResponse response = corpIdService.requestContentEncryptionKey();
        if (!"M00000".equals(response.code()) || response.content() == null) {
            throw new ResponseStatusException(
                HttpStatus.BAD_GATEWAY,
                "CorpID EXT-SEC-001 did not return a usable CEK response. code=" + response.code()
            );
        }

        CorpIdKeyResponse.KeyContent content = response.content();
        if (content.issueAt() == null || content.expiresIn() == null) {
            throw new ResponseStatusException(HttpStatus.BAD_GATEWAY, "CorpID CEK response is missing issueAt or expiresIn.");
        }

        try {
            byte[] decryptedCek = cekDecrypter.decrypt(content);
            try {
                cekCache.store(decryptedCek, content.issueAt(), content.expiresIn());
                return new Acquisition(response, cekCache.snapshot(), true);
            } finally {
                Arrays.fill(decryptedCek, (byte) 0);
            }
        } catch (RuntimeException exception) {
            throw new CekAcquisitionException(response, exception);
        }
    }

    /** Invoke only from an authenticated administration or certificate-rotation workflow. */
    public synchronized void revoke() {
        try {
            CorpIdKeyResponse response = corpIdService.revokeContentEncryptionKey();
            if (!"M00000".equals(response.code())) {
                throw new ResponseStatusException(
                    HttpStatus.BAD_GATEWAY,
                    "CorpID EXT-SEC-002 revokeKey failed. code=" + response.code()
                );
            }
        } finally {
            // A timeout can mean CorpID revoked the key but the response was lost. Do not reuse it.
            cekCache.clear();
        }
    }

    public CekCache.Snapshot snapshot() {
        return cekCache.snapshot();
    }

    public record Acquisition(CorpIdKeyResponse response, CekCache.Snapshot cek, boolean fetchedFromCorpId) {
    }
}

package com.example.innetsigning.corpid;

/** Response for EXT-SEC-001. secretKey is encrypted CEK, never a usable AES key. */
public record CorpIdKeyResponse(String txID, String code, String msg, KeyContent content) {

    public record KeyContent(String secretKey, String pubKey, Long issueAt, Long expiresIn) {
    }
}

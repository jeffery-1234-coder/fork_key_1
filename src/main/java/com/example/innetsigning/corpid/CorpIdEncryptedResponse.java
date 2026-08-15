package com.example.innetsigning.corpid;

/** Outer envelope for a CorpID encrypted POST API response. */
public record CorpIdEncryptedResponse(String txID, String code, String msg, String content) {
}

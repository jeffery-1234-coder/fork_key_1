package com.example.innetsigning.corpid;

public record CorpIdSigningResponse(String txID, String code, String msg, SigningContent content) {

    public record SigningContent(String ticketID, Boolean authByQR) {
    }
}

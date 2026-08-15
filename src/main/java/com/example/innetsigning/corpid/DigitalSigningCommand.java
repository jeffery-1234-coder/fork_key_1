package com.example.innetsigning.corpid;

import com.fasterxml.jackson.annotation.JsonProperty;

public record DigitalSigningCommand(
    String cAuthCode,
    boolean isDirectLogin,
    String businessId,
    String signType,
    boolean requireAuthProof,
    String source,
    String redirectUri,
    String state,
    @JsonProperty("hashCode") String documentHash,
    String signatureAlgorithm,
    String ubi,
    String department,
    String serviceName,
    String documentName
) {
}

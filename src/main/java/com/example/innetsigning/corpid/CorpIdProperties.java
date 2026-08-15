package com.example.innetsigning.corpid;

import java.net.URI;
import java.nio.file.Path;

import org.springframework.boot.context.properties.ConfigurationProperties;

@ConfigurationProperties(prefix = "corpid")
public record CorpIdProperties(
    URI apiBase,
    String clientId,
    String clientSecret,
    Ssl ssl,
    Kek kek,
    Auth auth
) {

    public record Ssl(Path trustStore, String trustStorePassword) {
    }

    /**
     * The private half of the encipherment certificate registered with CorpID.
     * Production deployments should replace the PKCS#12 implementation with an HSM/PKCS#11 provider.
     */
    public record Kek(
        Path keyStore,
        String keyStoreType,
        String keyStorePassword,
        String keyAlias,
        String privateKeyPassword,
        String rsaTransformation
    ) {
    }

    /** Settings for the browser-only QR authorisation step. */
    public record Auth(
        String qrPath,
        URI redirectUri,
        String scope,
        String cScope,
        String language,
        String ticketId
    ) {
    }
}

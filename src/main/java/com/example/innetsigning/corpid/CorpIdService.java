package com.example.innetsigning.corpid;

import java.io.IOException;
import java.net.URI;
import java.net.http.HttpClient;
import java.net.http.HttpRequest;
import java.net.http.HttpResponse;
import java.nio.charset.StandardCharsets;
import java.security.InvalidKeyException;
import java.security.NoSuchAlgorithmException;
import java.time.Duration;
import java.util.Arrays;
import java.util.Base64;
import java.util.UUID;

import javax.crypto.Mac;
import javax.crypto.spec.SecretKeySpec;

import com.fasterxml.jackson.core.JsonProcessingException;
import com.fasterxml.jackson.databind.ObjectMapper;
import org.springframework.http.HttpStatus;
import org.springframework.stereotype.Service;
import org.springframework.web.server.ResponseStatusException;

@Service
public class CorpIdService {

    private static final String GET_TOKEN_PATH = "api/eservice/v1/auth/getToken";
    private static final String INITIATE_SIGNING_PATH = "api/eservice/v1/signing/initiateRequest";
    private static final String GET_KEY_PATH = "api/eservice/v1/security/getKey";
    private static final String REVOKE_KEY_PATH = "api/eservice/v1/security/revokeKey";

    private final HttpClient httpClient;
    private final CorpIdProperties properties;
    private final ObjectMapper objectMapper;
    private final CekCache cekCache;
    private final CekAesGcmCipher cekAesGcmCipher;

    public CorpIdService(
        HttpClient corpIdHttpClient,
        CorpIdProperties properties,
        ObjectMapper objectMapper,
        CekCache cekCache,
        CekAesGcmCipher cekAesGcmCipher
    ) {
        this.httpClient = corpIdHttpClient;
        this.properties = properties;
        this.objectMapper = objectMapper;
        this.cekCache = cekCache;
        this.cekAesGcmCipher = cekAesGcmCipher;
    }

    public CorpIdTokenResponse getAccessToken(String cAuthCode, boolean isDirectLogin) {
        if (cAuthCode == null || cAuthCode.isBlank()) {
            throw new ResponseStatusException(HttpStatus.BAD_REQUEST, "cAuthCode is required.");
        }

        EncryptedResult<CorpIdTokenResponse.TokenContent> result = postEncrypted(
            apiUri(GET_TOKEN_PATH),
            new GetTokenRequest(cAuthCode, "authorization_code", isDirectLogin),
            CorpIdTokenResponse.TokenContent.class
        );
        return new CorpIdTokenResponse(result.response().txID(), result.response().code(), result.response().msg(), result.content());
    }

    public CorpIdKeyResponse requestContentEncryptionKey() {
        return postPlainSigned(apiUri(GET_KEY_PATH), java.util.Map.of(), CorpIdKeyResponse.class);
    }

    public CorpIdKeyResponse revokeContentEncryptionKey() {
        return postPlainSigned(apiUri(REVOKE_KEY_PATH), java.util.Map.of(), CorpIdKeyResponse.class);
    }

    public CorpIdSigningResponse initiateDigitalSigning(DigitalSigningCommand command) {
        CorpIdTokenResponse tokenResponse = getAccessToken(command.cAuthCode(), command.isDirectLogin());
        if (!"M00000".equals(tokenResponse.code()) || tokenResponse.content() == null) {
            throw new ResponseStatusException(
                HttpStatus.BAD_GATEWAY,
                "CorpID EXT-002 Get Access Token did not return a valid token."
            );
        }

        SigningRequest request = new SigningRequest(
            command.businessId(),
            tokenResponse.content().cAccessToken(),
            tokenResponse.content().cOpenID(),
            command.signType(),
            command.requireAuthProof(),
            command.source(),
            command.redirectUri(),
            command.state(),
            command.documentHash(),
            command.signatureAlgorithm(),
            command.ubi(),
            command.department(),
            command.serviceName(),
            command.documentName()
        );

        EncryptedResult<CorpIdSigningResponse.SigningContent> result = postEncrypted(
            apiUri(INITIATE_SIGNING_PATH), request, CorpIdSigningResponse.SigningContent.class
        );
        return new CorpIdSigningResponse(
            result.response().txID(), result.response().code(), result.response().msg(), result.content()
        );
    }

    private <T> T postPlainSigned(URI uri, Object requestBody, Class<T> responseType) {
        requireClientSecret();
        try {
            String body = objectMapper.writeValueAsString(requestBody);
            return postSignedJson(uri, body, responseType);
        } catch (JsonProcessingException e) {
            throw new IllegalStateException("Cannot process CorpID API JSON.", e);
        }
    }

    private <T> EncryptedResult<T> postEncrypted(URI uri, Object clearRequest, Class<T> contentType) {
        requireClientSecret();
        byte[] cek = cekCache.validKeyCopy().orElseThrow(() -> new ResponseStatusException(
            HttpStatus.PRECONDITION_REQUIRED,
            "A decrypted CorpID CEK is required before calling this API."
        ));
        try {
            String clearJson = objectMapper.writeValueAsString(clearRequest);
            String encryptedContent = cekAesGcmCipher.encryptJson(clearJson, cek);
            String body = objectMapper.writeValueAsString(new EncryptedRequest(encryptedContent));
            CorpIdEncryptedResponse response = postSignedJson(uri, body, CorpIdEncryptedResponse.class);
            if (!"M00000".equals(response.code()) || response.content() == null || response.content().isBlank()) {
                return new EncryptedResult<>(response, null);
            }

            String clearContent = cekAesGcmCipher.decryptJson(response.content(), cek);
            return new EncryptedResult<>(response, objectMapper.readValue(clearContent, contentType));
        } catch (JsonProcessingException e) {
            throw new IllegalStateException("Cannot process CorpID API JSON.", e);
        } finally {
            Arrays.fill(cek, (byte) 0);
        }
    }

    private <T> T postSignedJson(URI uri, String body, Class<T> responseType) {
        String timestamp = Long.toString(System.currentTimeMillis());
        String nonce = UUID.randomUUID().toString().replace("-", "");
        String signature = hmacSignature(properties.clientId(), "HmacSHA256", timestamp, nonce, body);
        HttpRequest request = HttpRequest.newBuilder(uri)
            .timeout(Duration.ofSeconds(30))
            .header("Content-Type", "application/json")
            .header("clientID", properties.clientId())
            .header("signatureMethod", "HmacSHA256")
            .header("signature", signature)
            .header("timestamp", timestamp)
            .header("nonce", nonce)
            .POST(HttpRequest.BodyPublishers.ofString(body, StandardCharsets.UTF_8))
            .build();

        try {
            HttpResponse<String> response = httpClient.send(request, HttpResponse.BodyHandlers.ofString(StandardCharsets.UTF_8));
            if (response.statusCode() >= 400) {
                throw new ResponseStatusException(
                    HttpStatus.BAD_GATEWAY, "CorpID API returned HTTP " + response.statusCode() + "."
                );
            }
            return objectMapper.readValue(response.body(), responseType);
        } catch (JsonProcessingException e) {
            throw new IllegalStateException("Cannot process CorpID API JSON.", e);
        } catch (IOException e) {
            throw new ResponseStatusException(HttpStatus.BAD_GATEWAY, "Cannot call the CorpID API.", e);
        } catch (InterruptedException e) {
            Thread.currentThread().interrupt();
            throw new ResponseStatusException(HttpStatus.GATEWAY_TIMEOUT, "CorpID API call was interrupted.", e);
        }
    }

    private String hmacSignature(String clientId, String method, String timestamp, String nonce, String body) {
        try {
            String message = clientId + method + timestamp + nonce + body;
            Mac mac = Mac.getInstance("HmacSHA256");
            mac.init(new SecretKeySpec(properties.clientSecret().getBytes(StandardCharsets.UTF_8), "HmacSHA256"));
            return Base64.getEncoder().encodeToString(mac.doFinal(message.getBytes(StandardCharsets.UTF_8)));
        } catch (NoSuchAlgorithmException | InvalidKeyException e) {
            throw new IllegalStateException("Cannot generate the CorpID HMAC signature.", e);
        }
    }

    private void requireClientSecret() {
        if (properties.clientId() == null || properties.clientId().isBlank()
            || properties.clientSecret() == null || properties.clientSecret().isBlank()) {
            throw new ResponseStatusException(
                HttpStatus.PRECONDITION_REQUIRED,
                "CORPID_CLIENT_SECRET and corpid.client-id must be configured."
            );
        }
    }

    private URI apiUri(String path) {
        return properties.apiBase().resolve(path);
    }

    private record GetTokenRequest(String cAuthCode, String grantType, boolean isDirectLogin) {
    }

    private record EncryptedRequest(String content) {
    }

    private record EncryptedResult<T>(CorpIdEncryptedResponse response, T content) {
    }

    private record SigningRequest(
        String businessID,
        String cAccessToken,
        String cOpenID,
        String signType,
        boolean requireAuthProof,
        String source,
        String redirectURI,
        String state,
        @com.fasterxml.jackson.annotation.JsonProperty("hashCode") String documentHash,
        String sigAlgo,
        String ubi,
        String department,
        String serviceName,
        String documentName
    ) {
    }
}

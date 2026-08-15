# InNet Signing

Spring Boot project for an InNet login and digital-signing integration.

## CorpID CEK readiness

`M00000` means CorpID accepted the `getKey` request. It is not the application readiness signal.
The application reports `cekDecrypted=true` only after it has Base64-decoded
`content.secretKey`, decrypted it with the private half of the registered KEK,
validated that the result is exactly 32 bytes (AES-256), and cached it until
`Instant.ofEpochMilli(issueAt).plusMillis(expiresIn)`.

Set these deployment secrets before enabling `corpid.verify-on-startup`:

```powershell
$env:CORPID_CLIENT_SECRET = '...'
$env:CORPID_KEK_KEYSTORE = 'C:\secure\corpid-kek.p12'
$env:CORPID_KEK_STORE_PASSWORD = '...'
$env:CORPID_KEK_PRIVATE_KEY_PASSWORD = '...'
$env:CORPID_KEK_KEY_ALIAS = '...'
```

`GET /corpid-connectivity` exposes only boolean CEK readiness and expiry metadata;
it never returns CEK material. Expired CEKs are evicted and re-requested when
`ensureValidCek()` is called. `POST /corpid-cek/revoke` invokes EXT-SEC-002 and
clears local CEK material even when the revoke outcome is uncertain, because a
timeout can mean CorpID revoked the key but the response was lost. It is intentionally
not exposed as a production self-service endpoint; wire the lifecycle service into
an authenticated administration workflow or a controlled certificate-rotation job.

## Open in VS Code

Open this folder in VS Code, then run:

```powershell
mvn spring-boot:run
```

Open `http://localhost:8080/`. The API returns a small JSON status response.

## Before enabling InNet login

Obtain the UAT integration information from InNet/ICAC: client ID, issuer or authorization/token endpoints, allowed redirect URI, scopes, and client authentication method. Add the OAuth2 registration to `src/main/resources/application.yml` only after receiving those values.

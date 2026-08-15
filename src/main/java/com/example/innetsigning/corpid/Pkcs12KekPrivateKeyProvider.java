package com.example.innetsigning.corpid;

import java.io.InputStream;
import java.nio.file.Files;
import java.security.KeyStore;
import java.security.PrivateKey;
import java.security.cert.Certificate;
import java.util.Base64;
import java.util.Arrays;

import org.springframework.stereotype.Component;

@Component
public class Pkcs12KekPrivateKeyProvider implements KekPrivateKeyProvider {

    private final CorpIdProperties properties;

    public Pkcs12KekPrivateKeyProvider(CorpIdProperties properties) {
        this.properties = properties;
    }

    @Override
    public PrivateKey privateKeyFor(String corpidPublicKey) {
        CorpIdProperties.Kek kek = properties.kek();
        if (kek == null || kek.keyStore() == null || kek.keyAlias() == null || kek.keyAlias().isBlank()) {
            throw new IllegalStateException("CorpID KEK keystore and key alias must be configured.");
        }

        char[] storePassword = requiredPassword(kek.keyStorePassword(), "CORPID_KEK_STORE_PASSWORD");
        char[] keyPassword = kek.privateKeyPassword() == null || kek.privateKeyPassword().isBlank()
            ? storePassword : kek.privateKeyPassword().toCharArray();
        String type = kek.keyStoreType() == null || kek.keyStoreType().isBlank() ? "PKCS12" : kek.keyStoreType();

        try (InputStream input = Files.newInputStream(kek.keyStore())) {
            KeyStore keyStore = KeyStore.getInstance(type);
            keyStore.load(input, storePassword);
            var key = keyStore.getKey(kek.keyAlias(), keyPassword);
            if (!(key instanceof PrivateKey privateKey)) {
                throw new IllegalStateException("Configured CorpID KEK alias does not contain a private key.");
            }
            verifyExpectedPublicKey(keyStore.getCertificate(kek.keyAlias()), corpidPublicKey);
            return privateKey;
        } catch (Exception e) {
            throw new IllegalStateException("Cannot load the CorpID KEK private key.", e);
        } finally {
            java.util.Arrays.fill(storePassword, '\0');
            if (keyPassword != storePassword) {
                java.util.Arrays.fill(keyPassword, '\0');
            }
        }
    }

    private void verifyExpectedPublicKey(Certificate certificate, String corpidPublicKey) {
        if (certificate == null) {
            throw new IllegalStateException("Configured CorpID KEK alias does not contain a certificate.");
        }
        try {
            byte[] expected = Base64.getMimeDecoder().decode(corpidPublicKey);
            try {
                if (!Arrays.equals(expected, certificate.getPublicKey().getEncoded())) {
                    throw new IllegalStateException("CorpID CEK was encrypted for a different KEK public key.");
                }
            } finally {
                Arrays.fill(expected, (byte) 0);
            }
        } catch (IllegalArgumentException e) {
            throw new IllegalStateException("CorpID pubKey is not valid Base64.", e);
        }
    }

    private char[] requiredPassword(String password, String settingName) {
        if (password == null || password.isBlank()) {
            throw new IllegalStateException(settingName + " must be configured.");
        }
        return password.toCharArray();
    }
}

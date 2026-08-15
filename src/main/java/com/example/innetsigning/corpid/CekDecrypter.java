package com.example.innetsigning.corpid;

import java.security.GeneralSecurityException;
import java.util.Base64;

import javax.crypto.Cipher;

import org.springframework.stereotype.Component;

@Component
public class CekDecrypter {

    private static final int AES_256_KEY_BYTES = 32;

    private final KekPrivateKeyProvider privateKeyProvider;
    private final CorpIdProperties properties;

    public CekDecrypter(KekPrivateKeyProvider privateKeyProvider, CorpIdProperties properties) {
        this.privateKeyProvider = privateKeyProvider;
        this.properties = properties;
    }

    public byte[] decrypt(CorpIdKeyResponse.KeyContent content) {
        if (content == null || isBlank(content.secretKey()) || isBlank(content.pubKey())) {
            throw new IllegalArgumentException("CorpID getKey response is missing secretKey or pubKey.");
        }

        byte[] cek = null;
        try {
            String transformation = properties.kek() == null || isBlank(properties.kek().rsaTransformation())
                ? "RSA/ECB/PKCS1Padding" : properties.kek().rsaTransformation();
            Cipher cipher = Cipher.getInstance(transformation);
            cipher.init(Cipher.DECRYPT_MODE, privateKeyProvider.privateKeyFor(content.pubKey()));
            cek = cipher.doFinal(Base64.getMimeDecoder().decode(content.secretKey()));
            if (cek.length != AES_256_KEY_BYTES) {
                throw new IllegalArgumentException(
                    "CorpID secretKey decrypted successfully but is not a 32-byte AES-256 CEK."
                );
            }
            return cek;
        } catch (GeneralSecurityException | IllegalArgumentException e) {
            if (cek != null) {
                java.util.Arrays.fill(cek, (byte) 0);
            }
            throw new IllegalStateException("Cannot decrypt and validate the CorpID CEK.", e);
        }
    }

    private boolean isBlank(String value) {
        return value == null || value.isBlank();
    }
}

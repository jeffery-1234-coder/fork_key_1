package com.example.innetsigning.corpid;

import static org.junit.jupiter.api.Assertions.assertArrayEquals;
import static org.junit.jupiter.api.Assertions.assertThrows;

import java.security.KeyPair;
import java.security.KeyPairGenerator;
import java.util.Base64;

import javax.crypto.Cipher;

import org.junit.jupiter.api.Test;

class CekDecrypterTests {

    @Test
    void decryptsA32ByteAes256Cek() throws Exception {
        KeyPair pair = rsaKeyPair();
        byte[] expected = new byte[32];
        for (int index = 0; index < expected.length; index++) {
            expected[index] = (byte) index;
        }
        CekDecrypter decrypter = decrypterFor(pair);
        byte[] actual = decrypter.decrypt(content(encrypt(pair, expected)));

        assertArrayEquals(expected, actual);
    }

    @Test
    void rejectsDecryptedKeysThatAreNotAes256Length() throws Exception {
        KeyPair pair = rsaKeyPair();
        CekDecrypter decrypter = decrypterFor(pair);

        assertThrows(IllegalStateException.class, () -> decrypter.decrypt(content(encrypt(pair, new byte[31]))));
    }

    private CekDecrypter decrypterFor(KeyPair pair) {
        CorpIdProperties properties = new CorpIdProperties(
            null, null, null, null,
            new CorpIdProperties.Kek(null, "PKCS12", null, "kek", null, "RSA/ECB/PKCS1Padding"),
            null
        );
        KekPrivateKeyProvider keyProvider = ignored -> pair.getPrivate();
        return new CekDecrypter(keyProvider, properties);
    }

    private CorpIdKeyResponse.KeyContent content(String secretKey) {
        return new CorpIdKeyResponse.KeyContent(secretKey, "placeholder", 1L, 1L);
    }

    private String encrypt(KeyPair pair, byte[] clearText) throws Exception {
        Cipher cipher = Cipher.getInstance("RSA/ECB/PKCS1Padding");
        cipher.init(Cipher.ENCRYPT_MODE, pair.getPublic());
        return Base64.getEncoder().encodeToString(cipher.doFinal(clearText));
    }

    private KeyPair rsaKeyPair() throws Exception {
        KeyPairGenerator generator = KeyPairGenerator.getInstance("RSA");
        generator.initialize(2048);
        return generator.generateKeyPair();
    }
}

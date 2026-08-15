package com.example.innetsigning.corpid;

import static org.assertj.core.api.Assertions.assertThat;
import static org.junit.jupiter.api.Assertions.assertThrows;

import java.security.SecureRandom;

import org.junit.jupiter.api.Test;

class CekAesGcmCipherTests {

    private final CekAesGcmCipher cipher = new CekAesGcmCipher();

    @Test
    void encryptsAndDecryptsCorpIdContentEnvelope() {
        byte[] cek = new byte[32];
        new SecureRandom().nextBytes(cek);

        String encrypted = cipher.encryptJson("{\"cAuthCode\":\"one-time-code\"}", cek);

        assertThat(encrypted).isNotEqualTo("{\"cAuthCode\":\"one-time-code\"}");
        assertThat(cipher.decryptJson(encrypted, cek)).isEqualTo("{\"cAuthCode\":\"one-time-code\"}");
    }

    @Test
    void rejectsContentWithAnInvalidInitialisationVector() {
        byte[] cek = new byte[32];
        assertThrows(IllegalStateException.class, () -> cipher.decryptJson("AAAAAQE=", cek));
    }
}

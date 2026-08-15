package com.example.innetsigning.corpid;

import java.nio.ByteBuffer;
import java.nio.charset.StandardCharsets;
import java.security.GeneralSecurityException;
import java.security.SecureRandom;
import java.util.Arrays;
import java.util.Base64;

import javax.crypto.Cipher;
import javax.crypto.spec.GCMParameterSpec;
import javax.crypto.spec.SecretKeySpec;

import org.springframework.stereotype.Component;

/** AES-256-GCM envelope used for CorpID POST request and response content fields. */
@Component
public class CekAesGcmCipher {

    private static final String TRANSFORMATION = "AES/GCM/NoPadding";
    private static final int CEK_LENGTH = 32;
    private static final int IV_LENGTH = 12;
    private static final int TAG_LENGTH_BITS = 128;

    private final SecureRandom secureRandom = new SecureRandom();

    public String encryptJson(String clearText, byte[] cek) {
        requireCek(cek);
        byte[] plainText = clearText.getBytes(StandardCharsets.UTF_8);
        byte[] iv = new byte[IV_LENGTH];
        byte[] encrypted = null;
        try {
            secureRandom.nextBytes(iv);
            Cipher cipher = Cipher.getInstance(TRANSFORMATION);
            cipher.init(Cipher.ENCRYPT_MODE, new SecretKeySpec(cek, "AES"), new GCMParameterSpec(TAG_LENGTH_BITS, iv));
            encrypted = cipher.doFinal(plainText);

            ByteBuffer envelope = ByteBuffer.allocate(Integer.BYTES + iv.length + encrypted.length);
            envelope.putInt(iv.length);
            envelope.put(iv);
            envelope.put(encrypted);
            return Base64.getEncoder().encodeToString(envelope.array());
        } catch (GeneralSecurityException e) {
            throw new IllegalStateException("Cannot encrypt CorpID API content.", e);
        } finally {
            Arrays.fill(plainText, (byte) 0);
            Arrays.fill(iv, (byte) 0);
            if (encrypted != null) Arrays.fill(encrypted, (byte) 0);
        }
    }

    public String decryptJson(String encryptedContent, byte[] cek) {
        requireCek(cek);
        byte[] envelope = null;
        byte[] iv = null;
        byte[] cipherText = null;
        byte[] plainText = null;
        try {
            envelope = Base64.getMimeDecoder().decode(encryptedContent);
            if (envelope.length <= Integer.BYTES) {
                throw new IllegalArgumentException("CorpID encrypted content is incomplete.");
            }

            ByteBuffer buffer = ByteBuffer.wrap(envelope);
            int ivLength = buffer.getInt();
            if (ivLength != IV_LENGTH || buffer.remaining() <= ivLength) {
                throw new IllegalArgumentException("CorpID encrypted content has an invalid IV.");
            }

            iv = new byte[ivLength];
            buffer.get(iv);
            cipherText = new byte[buffer.remaining()];
            buffer.get(cipherText);

            Cipher cipher = Cipher.getInstance(TRANSFORMATION);
            cipher.init(Cipher.DECRYPT_MODE, new SecretKeySpec(cek, "AES"), new GCMParameterSpec(TAG_LENGTH_BITS, iv));
            plainText = cipher.doFinal(cipherText);
            return new String(plainText, StandardCharsets.UTF_8);
        } catch (GeneralSecurityException | IllegalArgumentException e) {
            throw new IllegalStateException("Cannot decrypt CorpID API content.", e);
        } finally {
            if (envelope != null) Arrays.fill(envelope, (byte) 0);
            if (iv != null) Arrays.fill(iv, (byte) 0);
            if (cipherText != null) Arrays.fill(cipherText, (byte) 0);
            if (plainText != null) Arrays.fill(plainText, (byte) 0);
        }
    }

    private void requireCek(byte[] cek) {
        if (cek == null || cek.length != CEK_LENGTH) {
            throw new IllegalArgumentException("A valid 32-byte AES-256 CEK is required.");
        }
    }
}

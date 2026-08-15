package com.example.innetsigning.corpid;

import java.security.PrivateKey;

/** Boundary for the KEK private-key holder. An HSM implementation can replace the PKCS#12 provider. */
public interface KekPrivateKeyProvider {

    PrivateKey privateKeyFor(String corpidPublicKey);
}

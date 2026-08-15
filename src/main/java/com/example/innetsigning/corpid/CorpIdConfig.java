package com.example.innetsigning.corpid;

import java.io.InputStream;
import java.net.http.HttpClient;
import java.security.KeyStore;
import java.time.Duration;

import javax.net.ssl.SSLContext;
import javax.net.ssl.TrustManagerFactory;

import org.springframework.boot.context.properties.EnableConfigurationProperties;
import org.springframework.context.annotation.Bean;
import org.springframework.context.annotation.Configuration;

@Configuration
@EnableConfigurationProperties(CorpIdProperties.class)
public class CorpIdConfig {

    @Bean
    HttpClient corpIdHttpClient(CorpIdProperties properties) {
        return HttpClient.newBuilder()
            .connectTimeout(Duration.ofSeconds(15))
            .followRedirects(HttpClient.Redirect.NEVER)
            .sslContext(createSslContext(properties.ssl()))
            .build();
    }

    private SSLContext createSslContext(CorpIdProperties.Ssl sslProperties) {
        if (sslProperties == null || sslProperties.trustStore() == null) {
            try {
                SSLContext defaultContext = SSLContext.getInstance("TLS");
                defaultContext.init(null, null, null);
                return defaultContext;
            } catch (Exception e) {
                throw new IllegalStateException("Cannot initialise the default TLS truststore.", e);
            }
        }

        try (InputStream input = java.nio.file.Files.newInputStream(sslProperties.trustStore())) {
            KeyStore trustStore = KeyStore.getInstance("PKCS12");
            char[] password = sslProperties.trustStorePassword().toCharArray();
            trustStore.load(input, password);

            TrustManagerFactory trustManagerFactory = TrustManagerFactory.getInstance(
                TrustManagerFactory.getDefaultAlgorithm()
            );
            trustManagerFactory.init(trustStore);

            SSLContext sslContext = SSLContext.getInstance("TLS");
            sslContext.init(null, trustManagerFactory.getTrustManagers(), null);
            return sslContext;
        } catch (Exception e) {
            throw new IllegalStateException("Cannot load the CorpID TLS truststore.", e);
        }
    }
}

package com.example.innetsigning;

import com.example.innetsigning.corpid.CekLifecycleService;
import com.example.innetsigning.corpid.CekAcquisitionException;
import com.example.innetsigning.corpid.CorpIdConnectivityStatus;

import org.slf4j.Logger;
import org.slf4j.LoggerFactory;
import org.springframework.boot.ApplicationRunner;
import org.springframework.boot.SpringApplication;
import org.springframework.boot.autoconfigure.SpringBootApplication;
import org.springframework.boot.autoconfigure.condition.ConditionalOnProperty;
import org.springframework.context.annotation.Bean;
import org.springframework.web.server.ResponseStatusException;

@SpringBootApplication
public class InnetSigningApplication {

    private static final Logger LOGGER = LoggerFactory.getLogger(InnetSigningApplication.class);

    public static void main(String[] args) {
        SpringApplication.run(InnetSigningApplication.class, args);
    }

    @Bean
    @ConditionalOnProperty(prefix = "corpid", name = "verify-on-startup", havingValue = "true")
    ApplicationRunner verifyCorpIdApiConnectivity(
        CekLifecycleService cekLifecycleService,
        CorpIdConnectivityStatus connectivityStatus
    ) {
        return arguments -> {
            try {
                CekLifecycleService.Acquisition acquisition = cekLifecycleService.requestFreshCek();
                connectivityStatus.recordCekReady(acquisition.response(), acquisition.cek());
                LOGGER.info(
                    "CorpID CEK ready: httpStatus=200, code={}, transactionId={}, cekDecrypted=true, expiresAt={}",
                    acquisition.response().code(),
                    acquisition.response().txID(),
                    acquisition.cek().expiresAt()
                );
            } catch (CekAcquisitionException exception) {
                String message = exception.getMessage() == null
                    ? "CorpID returned a CEK, but it cannot be decrypted locally."
                    : exception.getMessage();
                connectivityStatus.recordCekUnavailable(exception.response(), message);
                LOGGER.warn("CorpID returned getKey successfully, but CEK is unavailable: {}", message);
            } catch (Exception exception) {
                String message = exception instanceof ResponseStatusException responseStatusException
                    ? responseStatusException.getReason()
                    : exception.getMessage();
                connectivityStatus.recordFailure(message == null ? exception.getClass().getSimpleName() : message);
                LOGGER.error("CorpID CEK readiness check failed.", exception);
            }
        };
    }
}

package com.example.innetsigning.web;

import java.util.Map;

import com.example.innetsigning.corpid.CorpIdConnectivityStatus;
import org.springframework.web.bind.annotation.GetMapping;
import org.springframework.web.bind.annotation.RestController;

@RestController
public class StatusController {

    private final CorpIdConnectivityStatus connectivityStatus;

    public StatusController(CorpIdConnectivityStatus connectivityStatus) {
        this.connectivityStatus = connectivityStatus;
    }

    @GetMapping("/api/status")
    public Map<String, String> home() {
        return Map.of("application", "innet-signing", "status", "running");
    }

    @GetMapping("/health")
    public Map<String, String> health() {
        return Map.of("status", "UP");
    }

    @GetMapping("/corpid-connectivity")
    public Map<String, Object> corpidConnectivity() {
        CorpIdConnectivityStatus.Snapshot result = connectivityStatus.snapshot();
        return Map.of(
            "externalApi", "POST https://isit-apigw.corpid-np.gov.hk/api/eservice/v1/security/getKey",
            "testStatus", result.status(),
            "message", result.message(),
            "corpidHttpStatus", result.corpidHttpStatus() == null ? "N/A" : result.corpidHttpStatus(),
            "corpidCode", result.corpidCode() == null ? "N/A" : result.corpidCode(),
            "corpidMessage", result.corpidMessage() == null ? "N/A" : result.corpidMessage(),
            "transactionId", result.transactionId() == null ? "N/A" : result.transactionId(),
            "cekDecrypted", result.cekDecrypted(),
            "cekValid", result.cekValid(),
            "cekExpiresAt", result.cekExpiresAt() == null ? "N/A" : result.cekExpiresAt().toString()
        );
    }
}

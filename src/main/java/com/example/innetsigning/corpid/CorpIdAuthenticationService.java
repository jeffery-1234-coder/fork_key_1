package com.example.innetsigning.corpid;

import org.springframework.http.HttpStatus;
import org.springframework.stereotype.Service;
import org.springframework.web.server.ResponseStatusException;

/** Exchanges a callback cAuthCode only after a usable CorpID CEK is available. */
@Service
public class CorpIdAuthenticationService {

    private static final String CEK_EXPIRED_CODE = "M30002";

    private final CekLifecycleService cekLifecycleService;
    private final CorpIdService corpIdService;

    public CorpIdAuthenticationService(CekLifecycleService cekLifecycleService, CorpIdService corpIdService) {
        this.cekLifecycleService = cekLifecycleService;
        this.corpIdService = corpIdService;
    }

    public AuthenticatedUser exchangeAuthorisationCode(String cAuthCode) {
        cekLifecycleService.ensureValidCek();
        CorpIdTokenResponse response = corpIdService.getAccessToken(cAuthCode, false);

        // CorpID specifies M30002 when its CEK is missing or expired. Refresh once and retry the one-time code.
        if (CEK_EXPIRED_CODE.equals(response.code())) {
            cekLifecycleService.requestFreshCek();
            response = corpIdService.getAccessToken(cAuthCode, false);
        }

        if (!"M00000".equals(response.code()) || response.content() == null) {
            throw new ResponseStatusException(
                HttpStatus.BAD_GATEWAY,
                "CorpID getToken did not return a valid token. code=" + response.code()
            );
        }

        CorpIdTokenResponse.TokenContent token = response.content();
        if (isBlank(token.cAccessToken()) || isBlank(token.cOpenID())) {
            throw new ResponseStatusException(HttpStatus.BAD_GATEWAY, "CorpID getToken response is missing token data.");
        }
        return new AuthenticatedUser(token.cAccessToken(), token.cOpenID(), token.cScope(), token.corpCount());
    }

    private boolean isBlank(String value) {
        return value == null || value.isBlank();
    }

    /** Stored only in the server-side HTTP session. Never return its tokens to the browser. */
    public record AuthenticatedUser(String cAccessToken, String cOpenId, String cScope, Integer corpCount) {
    }
}

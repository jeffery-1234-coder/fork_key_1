package com.example.innetsigning.corpid;

import java.net.URI;
import java.net.URLEncoder;
import java.nio.charset.StandardCharsets;
import java.security.MessageDigest;
import java.util.LinkedHashMap;
import java.util.Map;
import java.util.UUID;

import jakarta.servlet.http.HttpServletRequest;
import jakarta.servlet.http.HttpSession;

import org.springframework.http.HttpStatus;
import org.springframework.http.MediaType;
import org.springframework.http.ResponseEntity;
import org.springframework.web.bind.annotation.GetMapping;
import org.springframework.web.bind.annotation.RequestParam;
import org.springframework.web.bind.annotation.RestController;
import org.springframework.web.servlet.view.RedirectView;
import org.springframework.web.server.ResponseStatusException;

/** Browser redirect, callback validation, and server-side CorpID token exchange. */
@RestController
public class CorpIdLoginCallbackController {

    private static final String SESSION_STATE = "CORPID_AUTH_STATE";
    private static final String SESSION_FLOW = "CORPID_AUTH_FLOW";
    private static final String REAL_FLOW = "REAL";
    private static final String MOCK_FLOW = "MOCK";
    private static final String SESSION_AUTHENTICATED = "CORPID_AUTHENTICATED";
    private static final String SESSION_ACCESS_TOKEN = "CORPID_ACCESS_TOKEN";
    private static final String SESSION_OPEN_ID = "CORPID_OPEN_ID";
    private static final String SESSION_CORP_COUNT = "CORPID_CORP_COUNT";

    private final CorpIdProperties properties;
    private final CorpIdAuthenticationService authenticationService;

    public CorpIdLoginCallbackController(CorpIdProperties properties, CorpIdAuthenticationService authenticationService) {
        this.properties = properties;
        this.authenticationService = authenticationService;
    }

    @GetMapping("/corpid/auth/start")
    public RedirectView start(HttpServletRequest request, HttpSession session) {
        return startReal(request, session);
    }

    /** Redirects to the real CorpID iSIT QR endpoint stated in the API specification. */
    @GetMapping("/corpid/auth/start/real")
    public RedirectView startReal(HttpServletRequest request, HttpSession session) {
        CorpIdProperties.Auth auth = requiredAuthConfig();
        String state = createState(session, REAL_FLOW);
        return redirectTo(qrPageUri(auth, state, sourceFor(request.getHeader("User-Agent"))));
    }

    /** Redirects to the local test authorisation page and never calls CorpID. */
    @GetMapping("/corpid/auth/start/mock")
    public RedirectView startMock(HttpSession session) {
        return redirectTo(mockQrPageUri(createState(session, MOCK_FLOW)));
    }

    /** Local stand-in for the external iAM Smart QR authorisation screen. */
    @GetMapping(value = "/corpid/mock/qr", produces = MediaType.TEXT_HTML_VALUE)
    public ResponseEntity<String> mockQr(@RequestParam String state, HttpSession session) {
        if (!sameState((String) session.getAttribute(SESSION_STATE), state)) {
            return ResponseEntity.status(HttpStatus.BAD_REQUEST).body("Invalid mock authorisation request.");
        }

        String completeUrl = "/corpid/mock/complete?state=" + encode(state);
        String page = """
            <!doctype html>
            <html lang=\"en\">
            <head>
              <meta charset=\"utf-8\">
              <meta name=\"viewport\" content=\"width=device-width, initial-scale=1\">
              <title>iAM Smart Test Authorisation</title>
              <style>
                body { margin: 0; font-family: Arial, sans-serif; background: #f5f7fa; color: #172033; }
                main { max-width: 430px; margin: 72px auto; padding: 32px; background: #fff; border: 1px solid #d6dce5; }
                h1 { margin: 0 0 10px; font-size: 25px; } p { line-height: 1.5; color: #526174; }
                a { display: block; margin-top: 26px; padding: 13px 16px; background: #174a7c; color: #fff; text-align: center; text-decoration: none; font-weight: 700; }
              </style>
            </head>
            <body><main>
              <h1>iAM Smart</h1>
              <p>Test authorisation page. This simulates a successful QR approval without connecting to CorpID iSIT.</p>
              <a href=\"%s\">Approve and return to InNet</a>
            </main></body>
            </html>
            """.formatted(completeUrl);
        return ResponseEntity.ok().contentType(MediaType.TEXT_HTML).body(page);
    }

    @GetMapping("/corpid/mock/complete")
    public RedirectView mockComplete(@RequestParam String state) {
        // The external provider returns state unchanged. It never validates this application's session;
        // the callback below performs that validation once, before reporting success.
        URI callback = URI.create("/global/corpid/login?cCode=mock-authorisation-code&state=" + encode(state));
        return redirectTo(callback);
    }

    @GetMapping("/global/corpid/login")
    public ResponseEntity<Map<String, Object>> login(
        @RequestParam(name = "cAuthCode", required = false) String cAuthCode,
        @RequestParam(name = "authCode", required = false) String authCode,
        @RequestParam(name = "cCode", required = false) String cCode,
        @RequestParam(name = "code", required = false) String code,
        @RequestParam(name = "state", required = false) String state,
        HttpSession session
    ) {
        String expectedState = (String) session.getAttribute(SESSION_STATE);
        String flow = (String) session.getAttribute(SESSION_FLOW);
        session.removeAttribute(SESSION_STATE);
        session.removeAttribute(SESSION_FLOW);

        if (!sameState(expectedState, state)) {
            return ResponseEntity.status(HttpStatus.BAD_REQUEST).body(Map.of(
                "success", false,
                "status", "INVALID_STATE",
                "message", "The authorisation callback state could not be verified."
            ));
        }

        String authorisationCode = firstNonBlank(cAuthCode, authCode, cCode, code);
        if (authorisationCode == null) {
            return ResponseEntity.ok(Map.of(
                "success", false,
                "status", "AUTHORISATION_DENIED",
                "message", "The user did not grant authorisation.",
                "stateVerified", true,
                "authorisationReceived", false
            ));
        }

        if (MOCK_FLOW.equals(flow)) {
            return ResponseEntity.ok(callbackReceivedResponse());
        }

        try {
            CorpIdAuthenticationService.AuthenticatedUser user = authenticationService.exchangeAuthorisationCode(authorisationCode);
            session.setAttribute(SESSION_AUTHENTICATED, true);
            session.setAttribute(SESSION_ACCESS_TOKEN, user.cAccessToken());
            session.setAttribute(SESSION_OPEN_ID, user.cOpenId());
            session.setAttribute(SESSION_CORP_COUNT, user.corpCount());
            return ResponseEntity.ok(Map.of(
                "success", true,
                "status", "LOGIN_SESSION_ESTABLISHED",
                "message", "CorpID token exchange completed and the ICAC login session was created.",
                "stateVerified", true,
                "authenticated", true,
                "corpCount", user.corpCount() == null ? 0 : user.corpCount()
            ));
        } catch (CekAcquisitionException exception) {
            return ResponseEntity.status(HttpStatus.PRECONDITION_REQUIRED).body(Map.of(
                "success", false,
                "status", "CEK_UNAVAILABLE",
                "message", "CorpID token exchange requires the configured ICAC KEK private key.",
                "stateVerified", true
            ));
        } catch (ResponseStatusException exception) {
            return ResponseEntity.status(exception.getStatusCode()).body(Map.of(
                "success", false,
                "status", "TOKEN_EXCHANGE_FAILED",
                "message", "CorpID token exchange did not complete.",
                "stateVerified", true
            ));
        }
    }

    @GetMapping("/api/corpid/auth/session")
    public Map<String, Object> sessionStatus(HttpSession session) {
        boolean authenticated = Boolean.TRUE.equals(session.getAttribute(SESSION_AUTHENTICATED));
        Object corpCount = session.getAttribute(SESSION_CORP_COUNT);
        return Map.of(
            "authenticated", authenticated,
            "corpCount", corpCount == null ? 0 : corpCount
        );
    }

    private Map<String, Object> callbackReceivedResponse() {
        return Map.of(
            "success", true,
            "status", "AUTHORISATION_CALLBACK_RECEIVED",
            "message", "Mock authorisation callback received. Token exchange was not requested.",
            "stateVerified", true,
            "authorisationReceived", true
        );
    }

    private CorpIdProperties.Auth requiredAuthConfig() {
        CorpIdProperties.Auth auth = properties.auth();
        if (properties.apiBase() == null || isBlank(properties.clientId()) || auth == null
            || isBlank(auth.qrPath()) || auth.redirectUri() == null || isBlank(auth.scope())
            || isBlank(auth.cScope()) || isBlank(auth.language())) {
            throw new IllegalStateException("CorpID QR authorisation configuration is incomplete.");
        }
        return auth;
    }

    private String createState(HttpSession session, String flow) {
        String state = UUID.randomUUID().toString();
        session.setAttribute(SESSION_STATE, state);
        session.setAttribute(SESSION_FLOW, flow);
        return state;
    }

    private RedirectView redirectTo(URI destination) {
        RedirectView redirect = new RedirectView(destination.toString());
        redirect.setExposeModelAttributes(false);
        redirect.setHttp10Compatible(false);
        return redirect;
    }

    private URI mockQrPageUri(String state) {
        return URI.create("/corpid/mock/qr?state=" + encode(state));
    }

    private URI qrPageUri(CorpIdProperties.Auth auth, String state, String source) {
        Map<String, String> parameters = new LinkedHashMap<>();
        parameters.put("clientID", properties.clientId());
        parameters.put("responseType", "code");
        parameters.put("source", source);
        parameters.put("redirectURI", auth.redirectUri().toString());
        parameters.put("scope", auth.scope());
        parameters.put("cScope", auth.cScope());
        parameters.put("lang", auth.language());
        parameters.put("state", state);
        parameters.put("ticketID", auth.ticketId() == null ? "" : auth.ticketId());

        String query = parameters.entrySet().stream()
            .map(entry -> encode(entry.getKey()) + "=" + encode(entry.getValue()))
            .reduce((left, right) -> left + "&" + right)
            .orElseThrow();
        return URI.create(properties.apiBase().resolve(auth.qrPath()) + "?" + query);
    }

    private String encode(String value) {
        return URLEncoder.encode(value, StandardCharsets.UTF_8);
    }

    private boolean sameState(String expected, String actual) {
        return expected != null && actual != null && MessageDigest.isEqual(
            expected.getBytes(StandardCharsets.US_ASCII),
            actual.getBytes(StandardCharsets.US_ASCII)
        );
    }

    private String sourceFor(String userAgent) {
        String agent = userAgent == null ? "" : userAgent;
        if (agent.contains("Android")) {
            if (agent.contains("EdgA")) return "Android_Edge";
            if (agent.contains("Firefox")) return "Android_Firefox";
            if (agent.contains("SamsungBrowser")) return "Android_Samsung";
            return "Android_Chrome";
        }
        if (agent.contains("iPhone") || agent.contains("iPad")) {
            if (agent.contains("CriOS")) return "iOS_Chrome";
            if (agent.contains("FxiOS")) return "iOS_Firefox";
            if (agent.contains("EdgiOS")) return "iOS_Edge";
            return "iOS_Safari";
        }
        return "PC_Browser";
    }

    private String firstNonBlank(String... values) {
        for (String value : values) {
            if (!isBlank(value)) return value;
        }
        return null;
    }

    private boolean isBlank(String value) {
        return value == null || value.isBlank();
    }
}

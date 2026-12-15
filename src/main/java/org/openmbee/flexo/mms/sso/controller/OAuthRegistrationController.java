package org.openmbee.flexo.mms.sso.controller;

import org.openmbee.flexo.mms.sso.oauth.ClientRegistrationService;
import org.openmbee.flexo.mms.sso.oauth.OAuthException;
import org.springframework.http.CacheControl;
import org.springframework.http.HttpHeaders;
import org.springframework.http.HttpStatus;
import org.springframework.http.MediaType;
import org.springframework.http.ResponseEntity;
import org.springframework.web.bind.annotation.PostMapping;
import org.springframework.web.bind.annotation.RequestBody;
import org.springframework.web.bind.annotation.RequestHeader;
import org.springframework.web.bind.annotation.RestController;

import java.util.LinkedHashMap;
import java.util.Map;

/** Dynamic client registration endpoint (RFC 7591), disabled unless configured. */
@RestController
public class OAuthRegistrationController {

    private final ClientRegistrationService registrationService;

    public OAuthRegistrationController(ClientRegistrationService registrationService) {
        this.registrationService = registrationService;
    }

    @PostMapping(value = "/oauth/register", consumes = MediaType.APPLICATION_JSON_VALUE)
    public ResponseEntity<Map<String, Object>> register(
            @RequestBody(required = false) Map<String, Object> metadata,
            @RequestHeader(value = "Authorization", required = false) String authorization) {
        if (!registrationService.isEnabled()) {
            return ResponseEntity.status(HttpStatus.NOT_FOUND).build();
        }
        if (!registrationService.isAuthorized(authorization)) {
            return ResponseEntity.status(HttpStatus.UNAUTHORIZED)
                    .header(HttpHeaders.WWW_AUTHENTICATE, "Bearer error=\"invalid_token\"")
                    .body(error("invalid_token", "a valid initial access token is required"));
        }
        try {
            return ResponseEntity.status(HttpStatus.CREATED).cacheControl(CacheControl.noStore())
                    .body(registrationService.register(metadata));
        } catch (OAuthException e) {
            return ResponseEntity.status(e.getStatus()).cacheControl(CacheControl.noStore())
                    .body(error(e.getError(), e.getMessage()));
        }
    }

    private static Map<String, Object> error(String error, String description) {
        Map<String, Object> body = new LinkedHashMap<>();
        body.put("error", error);
        body.put("error_description", description);
        return body;
    }
}

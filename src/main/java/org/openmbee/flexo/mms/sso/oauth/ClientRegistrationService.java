package org.openmbee.flexo.mms.sso.oauth;

import org.openmbee.flexo.mms.sso.entity.RegisteredClient;
import org.openmbee.flexo.mms.sso.repository.RegisteredClientRepository;
import org.springframework.http.HttpStatus;
import org.springframework.security.crypto.factory.PasswordEncoderFactories;
import org.springframework.security.crypto.password.PasswordEncoder;
import org.springframework.stereotype.Service;
import org.springframework.transaction.annotation.Transactional;

import java.net.URI;
import java.nio.charset.StandardCharsets;
import java.security.MessageDigest;
import java.time.Instant;
import java.util.ArrayList;
import java.util.LinkedHashMap;
import java.util.List;
import java.util.Map;
import java.util.Optional;
import java.util.Set;

/**
 * Dynamic client registration (RFC 7591). Registered clients are never trusted, so users always
 * see the consent page; confidential clients receive a generated secret that is stored encoded.
 */
@Service
public class ClientRegistrationService {

    static final String CLIENT_ID_PREFIX = "dcr_";
    private static final Set<String> AUTH_METHODS = Set.of("none", "client_secret_basic", "client_secret_post");
    private static final Set<String> GRANT_TYPES = Set.of("authorization_code", "refresh_token");
    /** Code redemption always issues a refresh token, so the response reports both grants (RFC 7591 3.2.1). */
    private static final List<String> GRANTED_TYPES = List.of("authorization_code", "refresh_token");
    static final int MAX_REDIRECT_URIS = 10;
    private static final int MAX_NAME_LENGTH = 200;
    static final int MAX_REDIRECT_URI_LENGTH = 2048;

    private final OAuthServerProperties properties;
    private final OAuthServerProperties.Dcr config;
    private final RegisteredClientRepository repository;
    private final PasswordEncoder passwordEncoder = PasswordEncoderFactories.createDelegatingPasswordEncoder();

    public ClientRegistrationService(OAuthServerProperties properties, RegisteredClientRepository repository) {
        this.properties = properties;
        this.config = properties.getDcr();
        this.repository = repository;
    }

    public boolean isEnabled() {
        return properties.isEnabled() && config.isEnabled();
    }

    /** True when no initial access token is configured or the bearer token matches it. */
    public boolean isAuthorized(String authorizationHeader) {
        String expected = config.getInitialAccessToken();
        if (expected == null || expected.isBlank()) {
            return true;
        }
        if (authorizationHeader == null || !authorizationHeader.regionMatches(true, 0, "Bearer ", 0, 7)) {
            return false;
        }
        String presented = authorizationHeader.substring(7).trim();
        return MessageDigest.isEqual(TokenHashing.sha256(presented).getBytes(StandardCharsets.UTF_8),
                TokenHashing.sha256(expected).getBytes(StandardCharsets.UTF_8));
    }

    @Transactional(readOnly = true)
    public Optional<OAuthClient> find(String clientId) {
        if (!isEnabled() || clientId == null || !clientId.startsWith(CLIENT_ID_PREFIX)) {
            return Optional.empty();
        }
        return repository.findByClientId(clientId).map(c -> new OAuthClient(c.getClientId(), c.getEncodedSecret(),
                c.getClientName(), c.getRedirectUris(), false, false, true));
    }

    @Transactional
    public Map<String, Object> register(Map<String, Object> metadata) {
        if (metadata == null) {
            throw invalidMetadata("client metadata must be a JSON object");
        }
        if (config.getMaxClients() > 0 && repository.count() >= config.getMaxClients()) {
            throw new OAuthException(HttpStatus.SERVICE_UNAVAILABLE, "temporarily_unavailable",
                    "client registration limit reached");
        }

        List<String> redirectUris = redirectUris(metadata.get("redirect_uris"));
        String authMethod = optionalString(metadata, "token_endpoint_auth_method", "client_secret_basic");
        if (!AUTH_METHODS.contains(authMethod)) {
            throw invalidMetadata("token_endpoint_auth_method must be one of " + AUTH_METHODS);
        }
        List<String> grantTypes = stringList(metadata, "grant_types", List.of("authorization_code"));
        if (!GRANT_TYPES.containsAll(grantTypes) || !grantTypes.contains("authorization_code")) {
            throw invalidMetadata("grant_types must include authorization_code and may add refresh_token");
        }
        List<String> responseTypes = stringList(metadata, "response_types", List.of("code"));
        if (!List.of("code").equals(responseTypes.stream().distinct().toList())) {
            throw invalidMetadata("response_types must be [\"code\"]");
        }
        String name = optionalString(metadata, "client_name", null);
        if (name != null && name.length() > MAX_NAME_LENGTH) {
            throw invalidMetadata("client_name is too long");
        }

        String clientId = CLIENT_ID_PREFIX + TokenHashing.randomToken(24);
        String secret = "none".equals(authMethod) ? null : TokenHashing.randomToken(32);
        repository.save(new RegisteredClient(clientId,
                secret == null ? null : passwordEncoder.encode(secret), name, redirectUris, authMethod));

        Map<String, Object> body = new LinkedHashMap<>();
        body.put("client_id", clientId);
        body.put("client_id_issued_at", Instant.now().getEpochSecond());
        if (secret != null) {
            body.put("client_secret", secret);
            body.put("client_secret_expires_at", 0);
        }
        if (name != null) {
            body.put("client_name", name);
        }
        body.put("redirect_uris", redirectUris);
        body.put("grant_types", GRANTED_TYPES);
        body.put("response_types", List.of("code"));
        body.put("token_endpoint_auth_method", authMethod);
        return body;
    }

    private List<String> redirectUris(Object value) {
        if (!(value instanceof List<?> list) || list.isEmpty()) {
            throw new OAuthException(HttpStatus.BAD_REQUEST, "invalid_redirect_uri", "redirect_uris is required");
        }
        if (list.size() > MAX_REDIRECT_URIS) {
            throw new OAuthException(HttpStatus.BAD_REQUEST, "invalid_redirect_uri", "too many redirect_uris");
        }
        List<String> uris = new ArrayList<>();
        for (Object item : list) {
            if (!(item instanceof String uri) || uri.length() > MAX_REDIRECT_URI_LENGTH || uri.contains("\n")
                    || !CimdClientResolver.isAcceptableRedirectUri(uri) || !redirectHostAllowed(uri)) {
                throw new OAuthException(HttpStatus.BAD_REQUEST, "invalid_redirect_uri",
                        "redirect_uri is not allowed: " + item);
            }
            uris.add(uri);
        }
        return List.copyOf(uris);
    }

    /** Loopback and private-use-scheme redirects stay on the user's device, so the allow-list covers https hosts. */
    private boolean redirectHostAllowed(String value) {
        URI uri = URI.create(value);
        if (!"https".equalsIgnoreCase(uri.getScheme())) {
            return true;
        }
        return CimdClientResolver.hostMatches(uri.getHost(), config.getAllowedRedirectHosts());
    }

    private static String optionalString(Map<String, Object> metadata, String field, String fallback) {
        Object value = metadata.get(field);
        if (value == null) {
            return fallback;
        }
        if (!(value instanceof String s)) {
            throw invalidMetadata(field + " must be a string");
        }
        return s;
    }

    private static List<String> stringList(Map<String, Object> metadata, String field, List<String> fallback) {
        Object value = metadata.get(field);
        if (value == null) {
            return fallback;
        }
        if (!(value instanceof List<?> list) || list.isEmpty()
                || !list.stream().allMatch(String.class::isInstance)) {
            throw invalidMetadata(field + " must be a non-empty array of strings");
        }
        return list.stream().map(String.class::cast).toList();
    }

    private static OAuthException invalidMetadata(String description) {
        return new OAuthException(HttpStatus.BAD_REQUEST, "invalid_client_metadata", description);
    }
}

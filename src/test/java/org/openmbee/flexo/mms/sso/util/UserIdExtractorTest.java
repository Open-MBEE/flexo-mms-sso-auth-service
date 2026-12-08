package org.openmbee.flexo.mms.sso.util;

import org.junit.jupiter.api.BeforeEach;
import org.junit.jupiter.api.Test;
import org.springframework.security.oauth2.jwt.Jwt;
import org.springframework.test.util.ReflectionTestUtils;

import java.time.Instant;

import static org.junit.jupiter.api.Assertions.assertEquals;

class UserIdExtractorTest {

    private static final String ISSUER = "https://auth.example.com";

    private UserIdExtractor extractor;

    @BeforeEach
    void setUp() {
        extractor = new UserIdExtractor();
        ReflectionTestUtils.setField(extractor, "jwtUserIdField", "username");
        ReflectionTestUtils.setField(extractor, "groupSource", "ldap");
        ReflectionTestUtils.setField(extractor, "ldapUserNamespace", "jpl-ldap/user/");
        ReflectionTestUtils.setField(extractor, "jwtIssuer", ISSUER);
    }

    private static Jwt jwt(String issuer, String username) {
        return Jwt.withTokenValue("t").header("alg", "none")
                .issuer(issuer).claim("username", username)
                .issuedAt(Instant.now()).expiresAt(Instant.now().plusSeconds(60)).build();
    }

    @Test
    void ownLdapToken_stripsNamespace() {
        assertEquals("alice", extractor.extractUserIdFromJwt(jwt(ISSUER, "jpl-ldap/user/alice")));
    }

    @Test
    void otherIssuer_keepsUsername() {
        assertEquals("jpl-ldap/user/alice",
                extractor.extractUserIdFromJwt(jwt("https://idp.example.com", "jpl-ldap/user/alice")));
    }

    @Test
    void idpGroupSource_keepsUsername() {
        ReflectionTestUtils.setField(extractor, "groupSource", "idp");
        assertEquals("jpl-ldap/user/alice", extractor.extractUserIdFromJwt(jwt(ISSUER, "jpl-ldap/user/alice")));
    }
}

package org.openmbee.flexo.mms.sso.oauth;

import com.auth0.jwt.JWT;
import com.auth0.jwt.interfaces.DecodedJWT;
import tools.jackson.databind.ObjectMapper;
import org.junit.jupiter.api.Test;
import org.openmbee.flexo.mms.sso.config.TestSecurityConfig;
import org.openmbee.flexo.mms.sso.service.ApiKeyService;
import org.openmbee.flexo.mms.sso.service.LdapGroupService;
import org.openmbee.flexo.mms.sso.service.RefreshTokenService;
import org.springframework.beans.factory.annotation.Autowired;
import org.springframework.boot.webmvc.test.autoconfigure.AutoConfigureMockMvc;
import org.springframework.boot.test.context.SpringBootTest;
import org.springframework.test.context.bean.override.mockito.MockitoBean;
import org.springframework.context.annotation.Import;
import org.springframework.http.MediaType;
import org.springframework.security.oauth2.jwt.JwtDecoder;
import org.springframework.test.context.ActiveProfiles;
import org.springframework.test.web.servlet.MockMvc;

import java.util.List;

import static org.assertj.core.api.Assertions.assertThat;
import static org.mockito.Mockito.when;
import static org.springframework.test.web.servlet.request.MockMvcRequestBuilders.get;
import static org.springframework.test.web.servlet.request.MockMvcRequestBuilders.post;
import static org.springframework.test.web.servlet.result.MockMvcResultMatchers.status;

@SpringBootTest(properties = {
        "spring.datasource.url=jdbc:sqlite:build/ldap-namespace-test-${random.uuid}.db",
        "flexo.sso-auth-service.group_source=ldap",
        "flexo.sso-auth-service.ldap.user_namespace=jpl-ldap/user/"
})
@AutoConfigureMockMvc
@Import(TestSecurityConfig.class)
@ActiveProfiles("test")
class LdapUserNamespaceTest {

    @Autowired
    private MockMvc mockMvc;

    @Autowired
    private RefreshTokenService refreshTokenService;

    @Autowired
    private ApiKeyService apiKeyService;

    @MockitoBean
    private LdapGroupService ldapGroupService;

    @MockitoBean
    private JwtDecoder jwtDecoder;

    private final ObjectMapper mapper = new ObjectMapper();

    @Test
    void refreshedTokenUsernameHasNamespaceButLdapGetsBareUserId() throws Exception {
        when(ldapGroupService.lookupGroups("alice")).thenReturn(List.of("jpl-ldap/group/eng"));
        String refresh = refreshTokenService.issue("alice").value();

        String body = mockMvc.perform(post("/token").contentType(MediaType.APPLICATION_FORM_URLENCODED)
                        .param("grant_type", "refresh_token").param("refresh_token", refresh))
                .andExpect(status().isOk()).andReturn().getResponse().getContentAsString();

        DecodedJWT access = JWT.decode(mapper.readTree(body).get("access_token").asText());
        assertThat(access.getClaim("username").asString()).isEqualTo("jpl-ldap/user/alice");
        assertThat(access.getClaim("groups").asList(String.class)).containsExactly("jpl-ldap/group/eng");
    }

    @Test
    void apiKeyLoginUsernameHasNamespace() throws Exception {
        when(ldapGroupService.lookupGroups("bob")).thenReturn(List.of());
        String key = apiKeyService.generateApiKey("bob", "test", null, 1).getKeyValue();

        String body = mockMvc.perform(get("/api/login").header("Authorization", "Bearer " + key))
                .andExpect(status().isOk()).andReturn().getResponse().getContentAsString();

        assertThat(JWT.decode(mapper.readTree(body).get("token").asText()).getClaim("username").asString())
                .isEqualTo("jpl-ldap/user/bob");
    }
}

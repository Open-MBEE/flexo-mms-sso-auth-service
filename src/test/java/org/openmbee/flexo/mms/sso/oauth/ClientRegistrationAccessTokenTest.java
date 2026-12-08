package org.openmbee.flexo.mms.sso.oauth;

import org.junit.jupiter.api.Test;
import org.openmbee.flexo.mms.sso.config.TestSecurityConfig;
import org.springframework.beans.factory.annotation.Autowired;
import org.springframework.boot.webmvc.test.autoconfigure.AutoConfigureMockMvc;
import org.springframework.boot.test.context.SpringBootTest;
import org.springframework.test.context.bean.override.mockito.MockitoBean;
import org.springframework.context.annotation.Import;
import org.springframework.http.MediaType;
import org.springframework.security.oauth2.jwt.JwtDecoder;
import org.springframework.test.context.ActiveProfiles;
import org.springframework.test.web.servlet.MockMvc;
import org.springframework.test.web.servlet.request.MockHttpServletRequestBuilder;

import static org.springframework.test.web.servlet.request.MockMvcRequestBuilders.post;
import static org.springframework.test.web.servlet.result.MockMvcResultMatchers.*;

@SpringBootTest(properties = {
        "spring.datasource.url=jdbc:sqlite:build/oauth-dcr-test-${random.uuid}.db",
        "flexo.sso-auth-service.oauth.dcr.enabled=true",
        "flexo.sso-auth-service.oauth.dcr.initial_access_token=reg-token",
        "flexo.sso-auth-service.oauth.dcr.max_clients=1"
})
@AutoConfigureMockMvc
@Import(TestSecurityConfig.class)
@ActiveProfiles("test")
class ClientRegistrationAccessTokenTest {

    private static final String BODY = "{\"redirect_uris\":[\"http://127.0.0.1/cb\"],\"token_endpoint_auth_method\":\"none\"}";

    @Autowired
    private MockMvc mockMvc;

    @MockitoBean
    private JwtDecoder jwtDecoder;

    @Test
    void requiresInitialAccessTokenAndEnforcesLimit() throws Exception {
        mockMvc.perform(register())
                .andExpect(status().isUnauthorized())
                .andExpect(header().string("WWW-Authenticate", "Bearer error=\"invalid_token\""));
        mockMvc.perform(register().header("Authorization", "Bearer wrong"))
                .andExpect(status().isUnauthorized());
        mockMvc.perform(register().header("Authorization", "Bearer reg-token"))
                .andExpect(status().isCreated())
                .andExpect(jsonPath("$.client_id").isString());
        mockMvc.perform(register().header("Authorization", "Bearer reg-token"))
                .andExpect(status().isServiceUnavailable())
                .andExpect(jsonPath("$.error").value("temporarily_unavailable"));
    }

    private static MockHttpServletRequestBuilder register() {
        return post("/oauth/register").contentType(MediaType.APPLICATION_JSON).content(BODY);
    }
}

package org.openmbee.flexo.mms.sso;

import org.junit.jupiter.api.BeforeEach;
import org.junit.jupiter.api.Disabled;
import org.junit.jupiter.api.Test;
import org.mockito.Mockito;
import org.openmbee.flexo.mms.sso.config.SecurityConfig;
import org.openmbee.flexo.mms.sso.config.TestSecurityConfig;
import org.openmbee.flexo.mms.sso.controller.MainController;
import org.openmbee.flexo.mms.sso.entity.ApiKey;
import org.openmbee.flexo.mms.sso.oauth.ClientRegistrationService;
import org.openmbee.flexo.mms.sso.oauth.OAuthClientRegistry;
import org.openmbee.flexo.mms.sso.service.ApiKeyService;
import org.openmbee.flexo.mms.sso.service.AuthorizationCodeService;
import org.openmbee.flexo.mms.sso.service.ProvisioningService;
import org.openmbee.flexo.mms.sso.service.RefreshTokenService;
import org.openmbee.flexo.mms.sso.service.TokenSigner;
import org.openmbee.flexo.mms.sso.service.UserService;
import org.openmbee.flexo.mms.sso.util.UserIdExtractor;
import org.springframework.beans.factory.annotation.Autowired;
import org.springframework.boot.webmvc.test.autoconfigure.WebMvcTest;
import org.springframework.test.context.bean.override.mockito.MockitoBean;
import org.springframework.context.annotation.Import;
import org.springframework.http.MediaType;
import org.springframework.security.oauth2.jwt.BadJwtException;
import org.springframework.security.oauth2.jwt.JwtDecoder;
import org.springframework.test.context.ActiveProfiles;
import org.springframework.test.web.servlet.MockMvc;

import java.util.Arrays;
import java.util.List;
import java.util.Optional;

import static org.hamcrest.Matchers.*;
import static org.springframework.test.web.servlet.request.MockMvcRequestBuilders.*;
import static org.springframework.test.web.servlet.result.MockMvcResultMatchers.*;

// import the real SecurityConfig so its filter chains (not Boot's default fallback chain)
// are what the assertions exercise; TestSecurityConfig supplies the ClientRegistrationRepository
@WebMvcTest
@Import({TestSecurityConfig.class, SecurityConfig.class})
@ActiveProfiles("test")
public class EndpointsCompatibilityTest {

    @Autowired
    private MockMvc mockMvc;
    
    @MockitoBean
    private ApiKeyService apiKeyService;
    
    @MockitoBean
    private JwtDecoder jwtDecoder;
    
    @MockitoBean
    private MainController mainController;
    
    @MockitoBean
    private UserService userService;

    @MockitoBean
    private UserIdExtractor userIdExtractor;

    @MockitoBean
    private TokenSigner tokenSigner;

    @MockitoBean
    private ProvisioningService provisioningService;

    @MockitoBean
    private RefreshTokenService refreshTokenService;

    @MockitoBean
    private OAuthClientRegistry oauthClientRegistry;

    @MockitoBean
    private AuthorizationCodeService authorizationCodeService;

    @MockitoBean
    private ClientRegistrationService clientRegistrationService;

    @BeforeEach
    void usernameIsUserId() {
        Mockito.when(userService.jwtUsername(Mockito.anyString())).thenAnswer(i -> i.getArgument(0));
    }

    @Test
    public void testIndexEndpoint() throws Exception {
        // Setup the main controller to return the index template
        Mockito.when(mainController.home()).thenReturn("index");
        
        mockMvc.perform(get("/"))
            .andExpect(status().isOk())
            .andExpect(model().size(0))
            .andExpect(view().name("index"));
    }

    @Test
    @Disabled("no /check endpoint is implemented in this service; SecurityConfig permits the path "
            + "but no controller maps it (pre-existing legacy auth-service compatibility gap)")
    public void testCheckEndpointWithNoAuth() throws Exception {
        mockMvc.perform(get("/check")
            .contentType(MediaType.APPLICATION_JSON))
            .andExpect(status().isOk())
            .andExpect(jsonPath("$.user.name").value("anonymous"))
            .andExpect(jsonPath("$.user.groups").isEmpty());
    }

    @Test
    public void testLoginEndpointWithoutApiKey() throws Exception {
        mockMvc.perform(get("/api/login"))
            .andExpect(status().isUnauthorized());
    }
    
    @Test
    public void testLoginEndpointWithBearerAuth() throws Exception {
        // Mock API key validation to return empty (invalid API key)
        Mockito.when(apiKeyService.validateApiKey("test-api-key")).thenReturn(Optional.empty());

        // the bearer resolver then treats the value as a JWT; reject it
        // (BadJwtException specifically: JwtAuthenticationProvider translates it to a 401,
        // whereas a plain JwtException surfaces as an AuthenticationServiceException)
        Mockito.when(jwtDecoder.decode("test-api-key")).thenThrow(new BadJwtException("not a valid token"));

        mockMvc.perform(get("/api/login")
                .header("Authorization", "Bearer test-api-key"))
            .andExpect(status().isUnauthorized());
    }
    
    @Test
    public void testLoginEndpointWithValidApiKey() throws Exception {
        // Create a valid API key
        ApiKey apiKey = new ApiKey();
        apiKey.setUserId("testuser");
        apiKey.setKeyValue("valid-api-key");
        apiKey.setName("Test Key");
        
        // Mock API key validation to return the valid key
        Mockito.when(apiKeyService.validateApiKey("valid-api-key")).thenReturn(Optional.of(apiKey));
        
        // Mock user service to return groups
        List<String> groups = Arrays.asList("group1", "group2");
        Mockito.when(userService.getUserGroups("testuser")).thenReturn(groups);

        // Mock token signing (login now delegates to TokenSigner)
        Mockito.when(tokenSigner.sign(Mockito.eq("testuser"), Mockito.eq(groups), Mockito.anyLong()))
            .thenReturn("test-jwt-token");

        mockMvc.perform(get("/api/login")
                .header("Authorization", "Bearer valid-api-key"))
            .andExpect(status().isOk())
            .andExpect(jsonPath("$.token").exists());
    }

    @Test
    public void testLoginEndpointWithXApiKeyHeader() throws Exception {
        ApiKey apiKey = new ApiKey();
        apiKey.setUserId("testuser");
        apiKey.setKeyValue("valid-api-key");
        apiKey.setName("Test Key");
        Mockito.when(apiKeyService.validateApiKey("valid-api-key")).thenReturn(Optional.of(apiKey));

        List<String> groups = Arrays.asList("group1", "group2");
        Mockito.when(userService.getUserGroups("testuser")).thenReturn(groups);
        Mockito.when(tokenSigner.sign(Mockito.eq("testuser"), Mockito.eq(groups), Mockito.anyLong()))
            .thenReturn("test-jwt-token");

        mockMvc.perform(get("/api/login")
                .header("X-API-KEY", "valid-api-key"))
            .andExpect(status().isOk())
            .andExpect(jsonPath("$.token").value("test-jwt-token"));
    }

    @Test
    public void testOAuth2LoginErrorPageIsServedByWebChain() throws Exception {
        // /login?error is the OAuth2 login failure redirect; the stateless API chain must not answer it with 401
        mockMvc.perform(get("/login").param("error", ""))
            .andExpect(status().isOk())
            .andExpect(content().contentTypeCompatibleWith(MediaType.TEXT_HTML))
            .andExpect(content().string(containsString("Login with OAuth 2.0")));
    }
}

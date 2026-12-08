package org.openmbee.flexo.mms.sso.entity;

import jakarta.persistence.*;

import java.time.LocalDateTime;
import java.util.Arrays;
import java.util.List;

/** OAuth client created through dynamic client registration (RFC 7591). */
@Entity
@Table(name = "oauth_registered_clients", indexes = {
        @Index(name = "idx_oauth_registered_client_id", columnList = "clientId", unique = true)
})
public class RegisteredClient {

    @Id
    @GeneratedValue(strategy = GenerationType.IDENTITY)
    private Long id;

    @Column(nullable = false, unique = true)
    private String clientId;

    /** Spring Security encoded secret; null for public clients. */
    private String encodedSecret;

    private String clientName;

    /** Newline-separated redirect URIs, sized for the registration limits. */
    @Column(nullable = false, length = 20500)
    private String redirectUris;

    @Column(nullable = false)
    private String tokenEndpointAuthMethod;

    private LocalDateTime createdAt;

    @PrePersist
    void onCreate() {
        createdAt = LocalDateTime.now();
    }

    public RegisteredClient() {
    }

    public RegisteredClient(String clientId, String encodedSecret, String clientName,
                            List<String> redirectUris, String tokenEndpointAuthMethod) {
        this.clientId = clientId;
        this.encodedSecret = encodedSecret;
        this.clientName = clientName;
        this.redirectUris = String.join("\n", redirectUris);
        this.tokenEndpointAuthMethod = tokenEndpointAuthMethod;
    }

    public Long getId() { return id; }
    public String getClientId() { return clientId; }
    public String getEncodedSecret() { return encodedSecret; }
    public String getClientName() { return clientName; }
    public List<String> getRedirectUris() { return Arrays.asList(redirectUris.split("\n")); }
    public String getTokenEndpointAuthMethod() { return tokenEndpointAuthMethod; }
    public LocalDateTime getCreatedAt() { return createdAt; }
}

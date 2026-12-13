# Flexo MMS SSO Authentication Service

A Spring Boot microservice that provides authentication services for the Flexo Model Management System (MMS). This service supports OAuth2/OIDC authentication, API key management, and JWT generation.

## Features

- OAuth2/OIDC authentication integration
- API key management for service-to-service communication
- JWT token generation and validation
- User profile information retrieval
- Database support for both SQLite (development) and PostgreSQL (production)

## Quickstart

### Prerequisites

- Java 17 or higher
- Gradle 7.6+ (or use the included Gradle wrapper)
- SQLite for development or PostgreSQL for production

### Running Locally

1. Clone the repository:
   ```bash
   git clone https://github.com/Open-MBEE/flexo-mms-sso-auth-service.git
   cd flexo-mms-sso-auth-service
   ```

2. Build the project:
   ```bash
   ./gradlew build
   ```

3. Run the application:
   ```bash
   ./gradlew bootRun
   ```

The service will be available at http://localhost:3000.

### Configuration

The application can be configured through `application.yml`. Key configuration options:

```yaml
spring:
  datasource:
    url: jdbc:sqlite:sso-database.db # NOTE: This requires a writeable mount
    # For PostgreSQL use:
    # url: jdbc:postgresql://localhost:5432/sso_db
    # username: your_username
    # password: your_password
  security:
    oauth2:
      client:
        registration:
          oidc:
            client-id: your-client-id
            client-secret: your-client-secret
            redirect_uri: http://localhost:3000/login/oauth2/code/oidc
        provider:
          oidc:
            issuer-uri: https://your-identity-provider/
```
**_NOTE:_** All configuration options are mapped to environment variables that replace all special characters with underscore ("_"). For instance, `flexo.sso-auth-service.sso_user_id_field` would map to the environment variable `FLEXO_SSO_AUTH_SERVICE_SSO_USER_ID_FIELD`.

## Docker Support

### Pull the Docker Image

```bash
docker pull openmbee/flexo-mms-sso-auth-service:latest
```

### Building the Docker Image

Build the Docker image with:

```bash
docker build -t flexo-mms-sso-auth-service .
```

### Running with Docker Compose

A `docker-compose.yml` file is provided for easy deployment:

```bash
docker-compose up
```

This will start both the SSO service and a mock OIDC server for testing.

### Environment Variables

When running with Docker, you can override settings with environment variables:

```bash
docker run -p 8080:8080 \
  -e SPRING_PROFILES_ACTIVE=docker \
  -e SPRING_DATASOURCE_URL=jdbc:postgresql://db:5432/sso_db \
  -e SPRING_DATASOURCE_USERNAME=postgres \
  -e SPRING_DATASOURCE_PASSWORD=password \
  -e JWT_SECRET=same-secret-as-layer1 \
  -e SPRING_SECURITY_OAUTH2_CLIENT_REGISTRATION_OIDC_CLIENT_ID=your-client-id \
  -e SPRING_SECURITY_OAUTH2_CLIENT_REGISTRATION_OIDC_CLIENT_SECRET=your-client-secret \
  -e SPRING_SECURITY_OAUTH2_CLIENT_PROVIDER_OIDC_ISSUER_URI=https://your-identity-provider/ \
  -e FLEXO_SSO_AUTH_SERVICE_SSO_USER_ID_FIELD: username \
  -e FLEXO_SSO_AUTH_SERVICE_SSO_GROUP_CLAIMS_FIELD: groups \
  flexo-mms-sso-auth-service
```

## Setting Up SSO

### Configuring an OIDC Provider

1. Register an application with your OIDC provider (Auth0, Okta, Keycloak, etc.)
2. Configure the callback URL: `http://your-service-domain/login/oauth2/code/oidc`
3. Update `application.yml` or environment variables with:
   - Client ID
   - Client Secret
   - Issuer URI

### User Claims and Group Mapping

The service maps OIDC claims to user information and groups:

```yaml
flexo:
  sso-auth-service:
    sso_user_id_field: "sub"
    jwt_user_id_field: "preferred_username"
    group_claims_field: "groups"
```
**_NOTE:_** All configuration options are mapped to environment variables that replace all special characters with underscore ("_"). For instance, `flexo.sso-auth-service.sso_user_id_field` would map to the environment variable `FLEXO_SSO_AUTH_SERVICE_SSO_USER_ID_FIELD`.

- `sso_user_id_field`: Field in the ID token used as the primary user identifier
- `jwt_user_id_field`: Field to use as the username in issued JWTs (Typically the same as sso_user_id_field)
- `group_claims_field`: Field containing user groups/roles

### Groups from LDAP (alternative to the IdP group claim)

Set `group_source: ldap` (`FLEXO_GROUP_SOURCE=ldap`) to take JWT groups from LDAP instead of `group_claims_field`, as flexo-mms-auth-service does. Users still log in through the configured SSO; then:

1. The service lists layer1's existing groups (`GET {layer1_url}/groups` with a short-lived `super_admins` service token) and keeps those whose id starts with `group_namespace`, e.g. `ldap/group/eng`.
2. It searches LDAP with `group_search_filter`, filled with the user's DN (`user_dn_pattern` + `,` + `base`) and the candidate groups (`cn=eng)(cn=...`).
3. The user's matching groups go into the JWT as `ldap/group/eng`, so they line up with the layer1 groups and their policies.
4. If `user_namespace` is set, the JWT `username` is that prefix plus the user id (e.g. `ldap/user/alice`), like flexo-mms-auth-service's `userNamespace`. LDAP lookups still use the bare user id.

```yaml
flexo:
  sso-auth-service:
    group_source: ldap
    ldap:
      url: ldaps://ldap.example.org:636
      base: dc=example,dc=org
      user_dn_pattern: "uid=%s,ou=users"   # %s = the user id from sso_user_id_field
      user_namespace: ldap/user/           # optional prefix of the JWT username: ldap/user/<user id>
      bind_dn: cn=reader,dc=example,dc=org # service account used for the search; blank = anonymous bind
      bind_password: ...
      group_search_filter: "(&(objectclass=group)(uniqueMember=%s)(|(%s)))"
      group_attribute: cn
      group_namespace: ldap/group/
      layer1_url: http://layer1-service:8080
```

Groups are looked up at login, on every refresh, at token exchange and at API-key login, and stored on the user record. If layer1 or LDAP can't be reached, no token is issued (`503 temporarily_unavailable`), so memberships removed in LDAP are never reissued; a failed refresh leaves the refresh token usable for a retry. Group names match layer1's spelling even if LDAP's `cn` differs in case. Leave `bind_dn` and `bind_password` blank to search with an anonymous bind if the directory allows it; setting `bind_dn` without a password is rejected. Groups are only created in layer1 by its admins, so automatic provisioning is turned off in this mode. If layer1 has no groups in the namespace, the user gets no groups. Layer1's group list is cached for `layer1_groups_cache_ttl` milliseconds (60 seconds by default).

For `ldaps://`, the JVM must trust the LDAP server's certificate; add its CA to the truststore (e.g. `JAVA_TOOL_OPTIONS=-Djavax.net.ssl.trustStore=...`). For troubleshooting only, `insecure_skip_tls_verify: true` (`FLEXO_LDAP_INSECURE_SKIP_TLS_VERIFY`) makes the LDAP connection accept any certificate and hostname, and the service logs a warning at startup. Don't leave it on: anyone on the network path could impersonate the LDAP server and change users' groups. It affects only the LDAP connection.

## API Endpoints

### Authentication Endpoints

- `GET /login`: Initiates OIDC authentication flow
- `GET /api/login`: Exchanges an API key (`Authorization: Bearer <api-key>` or `X-API-KEY` header) for a JWT
- `GET /check`: Validates the current authentication
- `GET /api/userinfo`: Returns information about the current user

### API Key Management

Navigate to http://your-service-domain/user in order to manage and create API keys

## Multi-Org Support

### Token Exchange (`POST /token`)

An RFC 8693-shaped endpoint for exchanging an IdP-issued token for a short-lived layer1 JWT — e.g. from a JupyterHub `pre_spawn_start` hook:

```bash
curl -X POST http://your-service-domain/token \
  -d grant_type=urn:ietf:params:oauth:grant-type:token-exchange \
  -d subject_token_type=urn:ietf:params:oauth:token-type:access_token \
  -d subject_token=$IDP_ACCESS_TOKEN
# → { access_token, token_type, expires_in, refresh_token }
```

Long-running sessions renew with the rotating refresh token (reuse of a rotated token revokes the whole chain):

```bash
curl -X POST http://your-service-domain/token \
  -d grant_type=refresh_token \
  -d refresh_token=$REFRESH_TOKEN
```

Relevant settings: `flexo.sso-auth-service.idp_issuer_uri`, `idp_audience`, `jwt.access_duration`, `jwt.refresh_duration`, `jwt.refresh_absolute_duration`.

### Automatic Org / Policy Provisioning

IdP group names matching `flexo.sso-auth-service.org_group_pattern` (a regex with named capture groups `org` and `role`) drive idempotent, create-only provisioning of the org, group, and an org-scoped policy in layer1 at token issuance:

```yaml
flexo:
  sso-auth-service:
    org_group_pattern: "^flexo-(?<org>[a-z0-9-]{3,32})-(?<role>admin|contributor|reader)$"
    provisioning:
      enabled: true
      layer1_url: http://layer1-service:8080
      root_context: http://layer1-service  # layer1's FLEXO_MMS_ROOT_CONTEXT
```

A user in IdP group `flexo-acme-admin` gets org `acme` created (if absent) with an `AdminOrg`-tier policy bound to that group. Existing resources are never overwritten (`If-None-Match: *`). Role tiers map to layer1 roles via `provisioning.role_map`.

### Token Signing

One key signs every JWT: the tokens this service issues (`/api/login`, `POST /token`, OAuth) and the short-lived `super_admins` tokens it uses to call layer1 for provisioning and LDAP group lookup. Layer1 must verify with the same key.

| Setting | Environment | Purpose |
|---|---|---|
| `jwt.algorithm` | `JWT_ALGORITHM` | `HS256` (default) or `RS256` |
| `jwt.secret` | `JWT_SECRET` | HS256 shared secret; set layer1's `JWT_SECRET` (and the MCP server's, if it verifies with a secret) to the same value |
| `jwt.rsa.private_key` | `JWT_RSA_PRIVATE_KEY` | RS256 PKCS#8 PEM private key |

With RS256 the public key is served at `/.well-known/jwks.json` for layer1 and the MCP server to verify against, so no verifier holds a key that can sign tokens. Without `jwt.rsa.private_key`, an ephemeral key is generated at startup (tokens do not survive restarts or work across replicas).

### MCP OAuth (Authorization Server)

The service acts as an OAuth 2.1 authorization server for [MCP](https://modelcontextprotocol.io) clients, so each user signs in with the configured SSO and the MCP client receives a layer1-compatible JWT (same `iss`, `username` and `groups` claims as `/api/login`). The MCP server forwards that token to layer1 unchanged.

| Endpoint | Purpose |
|---|---|
| `GET /.well-known/oauth-authorization-server` (also `/.well-known/openid-configuration`) | RFC 8414 metadata |
| `GET /oauth/authorize` | Authorization code + PKCE (S256 only); logs in via SSO, then shows a consent page unless the client is `trusted` |
| `POST /token` `grant_type=authorization_code` | Redeems a code for an access token and a rotating refresh token |
| `POST /token` `grant_type=refresh_token` | Rotates the refresh token; OAuth chains may only be refreshed by the client they were issued to |
| `POST /oauth/revoke` | RFC 7009 revocation of a refresh token (revokes its whole chain) |
| `POST /oauth/register` | RFC 7591 dynamic client registration (when `dcr.enabled`) |

Access tokens carry `aud: [<jwt.audience>, <MCP resource>]` and a `client_id` claim; layer1 accepts them because its audience is included. Use RS256 so the MCP server and layer1 can verify tokens via `/.well-known/jwks.json` without sharing a secret.

Configuration (`flexo.sso-auth-service.oauth.*`, see `application.yml`):

- `issuer` / `FLEXO_OAUTH_ISSUER`: public URL of this service including the context path, e.g. `https://example.org/sso`.
- `resources` / `FLEXO_OAUTH_RESOURCES`: comma-separated MCP server URLs (RFC 8707 `resource`) tokens may be issued for, e.g. `https://example.org/mcp`.
- `clients`: known clients with `client_id`, optional `client_secret` (Spring Security encoded, e.g. `{bcrypt}...`), `name`, `redirect_uris` (exact match; loopback `http` URIs may use any port) and `trusted` (skip consent). Via environment: `FLEXO_SSOAUTHSERVICE_OAUTH_CLIENTS_0_CLIENTID`, `..._CLIENTS_0_REDIRECTURIS`, etc.
- `cimd.enabled` / `FLEXO_OAUTH_CIMD_ENABLED`: accept [Client ID Metadata Documents](https://datatracker.ietf.org/doc/draft-ietf-oauth-client-id-metadata-document/) (an `https` URL as `client_id`). Documents are fetched without redirects, size- and time-limited, cached, and rejected if the host resolves to a private address. `cimd.allowed_hosts` optionally restricts which hosts may serve them. Such clients are public and always see the consent page.
- `dcr.enabled` / `FLEXO_OAUTH_DCR_ENABLED`: accept [dynamic client registration](https://datatracker.ietf.org/doc/html/rfc7591) for clients that cannot be configured ahead of time. Clients may be public (`token_endpoint_auth_method: none`, PKCE only) or confidential (a generated `client_secret` is returned once and stored encoded); RFC 7591 defaults to `client_secret_basic` when the method is omitted. Registered clients always see the consent page. `dcr.initial_access_token` requires `Authorization: Bearer <token>` to register, `dcr.allowed_redirect_hosts` restricts `https` redirect hosts (loopback and private-use schemes are always allowed), and `dcr.max_clients` caps stored registrations.
- `access_duration`, `refresh_duration`, `refresh_absolute_duration`, `code_duration`: lifetimes in milliseconds.


## Advanced Configuration

### Custom Context Path
It is possible to serve this application on a url prefix, i.e. from a reverse proxy. Simply define the environment variable as follows:

```bash
export SERVER_SERVLET_CONTEXT_PATH=/sso
```
Ensure that the given string begins with a "/" and ends without the trailing "/".

## Development

### Running Tests

```bash
./gradlew test
```

## License

This project is licensed under the Apache License 2.0.
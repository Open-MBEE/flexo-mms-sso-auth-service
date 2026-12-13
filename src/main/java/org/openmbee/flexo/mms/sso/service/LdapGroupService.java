package org.openmbee.flexo.mms.sso.service;

import org.apache.jena.rdf.model.Model;
import org.apache.jena.rdf.model.ModelFactory;
import org.apache.jena.rdf.model.Property;
import org.apache.jena.rdf.model.Resource;
import org.apache.jena.rdf.model.Statement;
import org.apache.jena.riot.Lang;
import org.apache.jena.riot.RDFParser;
import org.apache.jena.vocabulary.RDF;
import org.openmbee.flexo.mms.sso.config.LdapGroupProperties;
import org.slf4j.Logger;
import org.slf4j.LoggerFactory;
import org.springframework.stereotype.Service;

import javax.naming.Context;
import javax.naming.NamingEnumeration;
import javax.naming.NamingException;
import javax.naming.directory.Attribute;
import javax.naming.directory.DirContext;
import javax.naming.directory.InitialDirContext;
import javax.naming.directory.SearchControls;
import javax.naming.directory.SearchResult;
import java.net.URI;
import java.net.http.HttpClient;
import java.net.http.HttpRequest;
import java.net.http.HttpResponse;
import java.nio.charset.StandardCharsets;
import java.time.Duration;
import java.time.Instant;
import java.util.ArrayList;
import java.util.HashMap;
import java.util.Hashtable;
import java.util.LinkedHashSet;
import java.util.List;
import java.util.Locale;
import java.util.Map;
import java.util.Set;
import java.util.concurrent.CompletableFuture;
import java.util.concurrent.ExecutionException;
import java.util.concurrent.TimeUnit;
import java.util.concurrent.TimeoutException;
import java.util.stream.Collectors;

/**
 * Resolves a user's groups from LDAP, limited to groups that already exist in layer1 (modeled on
 * flexo-mms-auth-service): layer1 group ids under {@code group_namespace} name the candidate LDAP groups,
 * and the user's memberships among them become JWT groups "{group_namespace}{name}".
 */
@Service
public class LdapGroupService {

    private static final Logger log = LoggerFactory.getLogger(LdapGroupService.class);
    private static final String MMS = "https://mms.openmbee.org/rdf/ontology/";

    private final LdapGroupProperties properties;
    private final TokenSigner tokenSigner;
    private final HttpClient httpClient;

    private volatile CachedGroups cachedGroups;

    public LdapGroupService(LdapGroupProperties properties, TokenSigner tokenSigner) {
        this.properties = properties;
        this.tokenSigner = tokenSigner;
        this.httpClient = HttpClient.newBuilder()
                .connectTimeout(Duration.ofMillis(properties.getTimeout()))
                .build();
        if (properties.isInsecureSkipTlsVerify()) {
            log.warn("LDAP TLS certificate and hostname verification is DISABLED (ldap.insecure_skip_tls_verify); "
                    + "anyone on the network path can impersonate the LDAP server and change users' groups");
        }
    }

    /**
     * Groups of {@code userId} as JWT group names; empty when layer1 has no groups in the namespace.
     *
     * @throws IllegalStateException when layer1 or LDAP cannot be queried
     */
    public List<String> lookupGroups(String userId) {
        if (properties.getUrl().isBlank() || properties.getLayer1Url().isBlank()) {
            throw new IllegalStateException("ldap.url and ldap.layer1_url must be configured");
        }
        // a DN with an empty password is an unauthenticated bind (RFC 4513 5.1.2), which servers may accept silently
        if (!properties.getBindDn().isBlank() && properties.getBindPassword().isBlank()) {
            throw new IllegalStateException("ldap.bind_password must be set when ldap.bind_dn is set");
        }
        Set<String> candidates = layer1GroupNames();
        if (candidates.isEmpty()) {
            return List.of();
        }

        String attribute = properties.getGroupAttribute();
        String userDn = String.format(properties.getUserDnPattern(), escapeDnValue(userId))
                + (properties.getBase().isBlank() ? "" : "," + properties.getBase());
        String alternatives = candidates.stream()
                .map(name -> attribute + "=" + escapeFilterValue(name))
                .collect(Collectors.joining(")("));
        String filter = String.format(properties.getGroupSearchFilter(), escapeFilterValue(userDn), alternatives);

        // LDAP compares cn case-insensitively; prefer an exact layer1 id, else the layer1 spelling
        Map<String, String> candidatesByLowerCase = new HashMap<>();
        candidates.forEach(name -> candidatesByLowerCase.putIfAbsent(name.toLowerCase(Locale.ROOT), name));

        Set<String> groups = new LinkedHashSet<>();
        DirContext context = null;
        try {
            context = new InitialDirContext(environment());
            SearchControls controls = new SearchControls();
            controls.setSearchScope(SearchControls.SUBTREE_SCOPE);
            controls.setReturningAttributes(new String[]{attribute});
            controls.setTimeLimit((int) properties.getTimeout());
            NamingEnumeration<SearchResult> results = context.search(properties.getBase(), filter, controls);
            while (results.hasMore()) {
                Attribute values = results.next().getAttributes().get(attribute);
                if (values == null) {
                    continue;
                }
                for (int i = 0; i < values.size(); i++) {
                    // the search filter should already restrict this; keep only groups layer1 knows
                    String value = String.valueOf(values.get(i));
                    String name = candidates.contains(value) ? value
                            : candidatesByLowerCase.get(value.toLowerCase(Locale.ROOT));
                    if (name != null) {
                        groups.add(properties.getGroupNamespace() + name);
                    }
                }
            }
        } catch (NamingException e) {
            // toString includes the root cause, e.g. a TLS or connect failure behind "host:636"
            throw new IllegalStateException("LDAP group search failed: " + e, e);
        } finally {
            if (context != null) {
                try {
                    context.close();
                } catch (NamingException ignored) {
                    // nothing to clean up
                }
            }
        }
        return new ArrayList<>(groups);
    }

    /** Names (without namespace) of layer1 groups in the configured namespace, cached briefly. */
    Set<String> layer1GroupNames() {
        CachedGroups cached = cachedGroups;
        if (cached != null && cached.fetchedAt().plusMillis(properties.getLayer1GroupsCacheTtl()).isAfter(Instant.now())) {
            return cached.names();
        }
        Set<String> names = fetchLayer1GroupNames();
        cachedGroups = new CachedGroups(names, Instant.now());
        return names;
    }

    private Set<String> fetchLayer1GroupNames() {
        String base = properties.getLayer1Url().replaceAll("/+$", "");
        String token = tokenSigner.sign(properties.getServiceUsername(), List.of(properties.getSuperAdminsGroupId()), 60_000);
        HttpRequest request = HttpRequest.newBuilder()
                .uri(URI.create(base + "/groups"))
                .timeout(Duration.ofMillis(properties.getTimeout()))
                .header("Authorization", "Bearer " + token)
                .header("Accept", "text/turtle")
                .GET()
                .build();
        // the request timeout only covers the headers, so bound the whole exchange including the body
        CompletableFuture<HttpResponse<String>> pending =
                httpClient.sendAsync(request, HttpResponse.BodyHandlers.ofString(StandardCharsets.UTF_8));
        HttpResponse<String> response;
        try {
            response = pending.get(properties.getTimeout(), TimeUnit.MILLISECONDS);
        } catch (ExecutionException | TimeoutException e) {
            pending.cancel(true);
            throw new IllegalStateException("layer1 group listing failed: " + e, e);
        } catch (InterruptedException e) {
            pending.cancel(true);
            Thread.currentThread().interrupt();
            throw new IllegalStateException("layer1 group listing interrupted", e);
        }
        if (response.statusCode() != 200) {
            throw new IllegalStateException("layer1 GET /groups returned " + response.statusCode());
        }

        Model model = ModelFactory.createDefaultModel();
        RDFParser.create().fromString(response.body()).base(base + "/groups").lang(Lang.TURTLE).parse(model);
        Resource groupClass = model.createResource(MMS + "Group");
        Property id = model.createProperty(MMS + "id");
        String namespace = properties.getGroupNamespace();

        Set<String> names = new LinkedHashSet<>();
        model.listSubjectsWithProperty(RDF.type, groupClass).forEachRemaining(group -> {
            Statement statement = group.getProperty(id);
            if (statement != null && statement.getObject().isLiteral()) {
                String groupId = statement.getString();
                if (groupId.startsWith(namespace) && groupId.length() > namespace.length()) {
                    names.add(groupId.substring(namespace.length()));
                }
            }
        });
        log.debug("layer1 has {} groups in namespace '{}'", names.size(), namespace);
        return names;
    }

    private Hashtable<String, Object> environment() {
        Hashtable<String, Object> env = new Hashtable<>();
        env.put(Context.INITIAL_CONTEXT_FACTORY, "com.sun.jndi.ldap.LdapCtxFactory");
        env.put(Context.PROVIDER_URL, properties.getUrl());
        env.put(Context.REFERRAL, "ignore");
        env.put("com.sun.jndi.ldap.connect.timeout", String.valueOf(properties.getTimeout()));
        env.put("com.sun.jndi.ldap.read.timeout", String.valueOf(properties.getTimeout()));
        if (properties.isInsecureSkipTlsVerify() && properties.getUrl().toLowerCase(Locale.ROOT).startsWith("ldaps:")) {
            env.put("java.naming.ldap.factory.socket", InsecureLdapSocketFactory.class.getName());
        }
        // a blank bind_dn binds anonymously
        if (!properties.getBindDn().isBlank()) {
            env.put(Context.SECURITY_AUTHENTICATION, "simple");
            env.put(Context.SECURITY_PRINCIPAL, properties.getBindDn());
            env.put(Context.SECURITY_CREDENTIALS, properties.getBindPassword());
        }
        return env;
    }

    /** RFC 4514 escaping of an attribute value inside a DN. */
    static String escapeDnValue(String value) {
        StringBuilder sb = new StringBuilder();
        for (int i = 0; i < value.length(); i++) {
            char c = value.charAt(i);
            boolean edgeSpace = c == ' ' && (i == 0 || i == value.length() - 1);
            if ("\\,+\"<>;=".indexOf(c) >= 0 || edgeSpace || (c == '#' && i == 0)) {
                sb.append('\\').append(c);
            } else if (c == '\0') {
                sb.append("\\00");
            } else {
                sb.append(c);
            }
        }
        return sb.toString();
    }

    /** RFC 4515 escaping of an assertion value inside a search filter. */
    static String escapeFilterValue(String value) {
        StringBuilder sb = new StringBuilder();
        for (char c : value.toCharArray()) {
            switch (c) {
                case '\\' -> sb.append("\\5c");
                case '*' -> sb.append("\\2a");
                case '(' -> sb.append("\\28");
                case ')' -> sb.append("\\29");
                case '\0' -> sb.append("\\00");
                default -> sb.append(c);
            }
        }
        return sb.toString();
    }

    private record CachedGroups(Set<String> names, Instant fetchedAt) {}
}

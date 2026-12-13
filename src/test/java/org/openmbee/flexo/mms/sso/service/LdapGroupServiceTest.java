package org.openmbee.flexo.mms.sso.service;

import com.sun.net.httpserver.HttpServer;
import com.unboundid.ldap.listener.InMemoryDirectoryServer;
import com.unboundid.ldap.listener.InMemoryDirectoryServerConfig;
import com.unboundid.ldap.listener.InMemoryListenerConfig;
import com.unboundid.ldap.listener.SelfSignedCertificateGenerator;
import com.unboundid.util.ObjectPair;
import com.unboundid.util.ssl.KeyStoreKeyManager;
import com.unboundid.util.ssl.SSLUtil;
import org.junit.jupiter.api.AfterEach;
import org.junit.jupiter.api.BeforeEach;
import org.junit.jupiter.api.Test;
import org.openmbee.flexo.mms.sso.config.LdapGroupProperties;

import java.io.File;
import java.net.InetSocketAddress;
import java.nio.charset.StandardCharsets;
import java.util.List;
import java.util.concurrent.atomic.AtomicInteger;
import java.util.concurrent.atomic.AtomicReference;

import static org.junit.jupiter.api.Assertions.*;
import static org.mockito.ArgumentMatchers.anyList;
import static org.mockito.ArgumentMatchers.anyLong;
import static org.mockito.ArgumentMatchers.eq;
import static org.mockito.Mockito.mock;
import static org.mockito.Mockito.when;

class LdapGroupServiceTest {

    private static final String BASE = "dc=openmbee,dc=org";
    private static final String GROUPS_TTL = """
            @prefix mms: <https://mms.openmbee.org/rdf/ontology/> .
            <http://layer1-service/groups/ldap%2Fgroup%2FEng> a mms:Group ; mms:id "ldap/group/Eng" .
            <http://layer1-service/groups/ldap%2Fgroup%2Feng> a mms:Group ; mms:id "ldap/group/eng" .
            <http://layer1-service/groups/ldap%2Fgroup%2Fhr> a mms:Group ; mms:id "ldap/group/hr" .
            <http://layer1-service/groups/ldap%2Fgroup%2Fqa> a mms:Group ; mms:id "ldap/group/qa" .
            <http://layer1-service/groups/super_admins> a mms:Group ; mms:id "super_admins" .
            """;

    private InMemoryDirectoryServer ldap;
    private HttpServer layer1;
    private final AtomicInteger layer1Requests = new AtomicInteger();
    private final AtomicReference<String> layer1Authorization = new AtomicReference<>();
    private volatile String groupsBody = GROUPS_TTL;
    private LdapGroupProperties properties;
    private LdapGroupService service;

    @BeforeEach
    void setUp() throws Exception {
        InMemoryDirectoryServerConfig config = new InMemoryDirectoryServerConfig(BASE);
        config.setSchema(null);
        ObjectPair<File, char[]> keyStore =
                SelfSignedCertificateGenerator.generateTemporarySelfSignedCertificate("test", "JKS");
        SSLUtil serverSsl = new SSLUtil(
                new KeyStoreKeyManager(keyStore.getFirst(), keyStore.getSecond(), "JKS", null), null);
        config.setListenerConfigs(
                InMemoryListenerConfig.createLDAPConfig("LDAP"),
                InMemoryListenerConfig.createLDAPSConfig("LDAPS", serverSsl.createSSLServerSocketFactory()));
        config.addAdditionalBindCredentials("cn=admin", "secret");
        ldap = new InMemoryDirectoryServer(config);
        ldap.add("dn: " + BASE, "objectClass: domain", "dc: openmbee");
        ldap.add("dn: ou=users," + BASE, "objectClass: organizationalUnit", "ou: users");
        ldap.add("dn: uid=alice,ou=users," + BASE, "objectClass: person", "uid: alice");
        ldap.add("dn: uid=bob,ou=users," + BASE, "objectClass: person", "uid: bob");
        ldap.add("dn: ou=groups," + BASE, "objectClass: organizationalUnit", "ou: groups");
        addGroup("eng", "alice");
        addGroup("ops", "alice");
        addGroup("hr", "bob");
        addGroup("QA", "bob");
        ldap.startListening();

        layer1 = HttpServer.create(new InetSocketAddress("127.0.0.1", 0), 0);
        layer1.createContext("/groups", exchange -> {
            layer1Requests.incrementAndGet();
            layer1Authorization.set(exchange.getRequestHeaders().getFirst("Authorization"));
            byte[] body = groupsBody.getBytes(StandardCharsets.UTF_8);
            exchange.getResponseHeaders().add("Content-Type", "text/turtle");
            exchange.sendResponseHeaders(200, body.length);
            exchange.getResponseBody().write(body);
            exchange.close();
        });
        layer1.createContext("/stalled/groups", exchange -> {
            exchange.sendResponseHeaders(200, 1000);
            exchange.getResponseBody().flush();
            try {
                Thread.sleep(5000);
            } catch (InterruptedException ignored) {
                Thread.currentThread().interrupt();
            }
            exchange.close();
        });
        layer1.setExecutor(java.util.concurrent.Executors.newCachedThreadPool());
        layer1.start();

        properties = new LdapGroupProperties();
        properties.setUrl("ldap://127.0.0.1:" + ldap.getListenPort("LDAP"));
        properties.setBase(BASE);
        properties.setBindDn("cn=admin");
        properties.setBindPassword("secret");
        properties.setLayer1Url("http://127.0.0.1:" + layer1.getAddress().getPort() + "/");

        signer = mock(TokenSigner.class);
        when(signer.sign(eq("sso-provisioner"), anyList(), anyLong())).thenReturn("service-token");
        service = new LdapGroupService(properties, signer);
    }

    private TokenSigner signer;

    @AfterEach
    void tearDown() {
        ldap.shutDown(true);
        layer1.stop(0);
    }

    private void addGroup(String cn, String member) throws Exception {
        ldap.add("dn: cn=" + cn + ",ou=groups," + BASE, "objectClass: group", "cn: " + cn,
                "uniqueMember: uid=" + member + ",ou=users," + BASE);
    }

    @Test
    void returnsLdapMembershipsAmongLayer1Groups() {
        assertEquals(List.of("ldap/group/eng"), service.lookupGroups("alice"));
        assertEquals(List.of("ldap/group/hr", "ldap/group/qa"), service.lookupGroups("bob"));
        assertEquals("Bearer service-token", layer1Authorization.get());
    }

    @Test
    void ldapsRejectsUntrustedCertificateByDefault() {
        properties.setUrl("ldaps://127.0.0.1:" + ldap.getListenPort("LDAPS"));
        IllegalStateException e = assertThrows(IllegalStateException.class, () -> service.lookupGroups("alice"));
        assertTrue(e.getMessage().contains("SSLHandshakeException"), e.getMessage());
    }

    @Test
    void ldapsAcceptsUntrustedCertificateWhenVerificationSkipped() {
        properties.setInsecureSkipTlsVerify(true);
        properties.setUrl("ldaps://127.0.0.1:" + ldap.getListenPort("LDAPS"));
        assertEquals(List.of("ldap/group/eng"), service.lookupGroups("alice"));
    }

    @Test
    void plainLdapIgnoresTlsSkip() {
        properties.setInsecureSkipTlsVerify(true);
        assertEquals(List.of("ldap/group/eng"), service.lookupGroups("alice"));
    }

    @Test
    void cachesLayer1GroupListing() {
        service.lookupGroups("alice");
        service.lookupGroups("bob");
        assertEquals(1, layer1Requests.get());
    }

    @Test
    void noLayer1GroupsInNamespaceSkipsLdap() {
        groupsBody = """
                @prefix mms: <https://mms.openmbee.org/rdf/ontology/> .
                <http://layer1-service/groups/super_admins> a mms:Group ; mms:id "super_admins" .
                """;
        properties.setUrl("ldap://127.0.0.1:1");
        assertEquals(List.of(), service.lookupGroups("alice"));
    }

    @Test
    void escapesUserIdInFilter() {
        assertEquals(List.of(), service.lookupGroups("*"));
        assertEquals(List.of(), service.lookupGroups("alice,ou=users)(uid=*"));
    }

    @Test
    void unreachableLdapThrows() {
        properties.setUrl("ldap://127.0.0.1:1");
        IllegalStateException e = assertThrows(IllegalStateException.class, () -> service.lookupGroups("alice"));
        assertTrue(e.getMessage().contains("Root exception is java.net.ConnectException"), e.getMessage());
    }

    @Test
    void stalledLayer1BodyTimesOut() {
        properties.setLayer1Url("http://127.0.0.1:" + layer1.getAddress().getPort() + "/stalled");
        properties.setTimeout(500);
        long start = System.currentTimeMillis();
        assertThrows(IllegalStateException.class, () -> service.lookupGroups("alice"));
        assertTrue(System.currentTimeMillis() - start < 3000);
    }

    @Test
    void unconfiguredThrows() {
        properties.setUrl("");
        assertThrows(IllegalStateException.class, () -> service.lookupGroups("alice"));
    }

    @Test
    void anonymousBindWhenBindDnIsBlank() {
        List<String> authenticated = service.lookupGroups("alice");
        properties.setBindDn("");
        properties.setBindPassword("");
        assertEquals(authenticated, new LdapGroupService(properties, signer).lookupGroups("alice"));
    }

    @Test
    void bindDnWithoutPasswordThrows() {
        properties.setBindPassword("");
        assertThrows(IllegalStateException.class, () -> service.lookupGroups("alice"));
    }

    @Test
    void escaping() {
        assertEquals("a\\,b\\=c", LdapGroupService.escapeDnValue("a,b=c"));
        assertEquals("\\2a\\28x\\29\\5c", LdapGroupService.escapeFilterValue("*(x)\\"));
    }
}

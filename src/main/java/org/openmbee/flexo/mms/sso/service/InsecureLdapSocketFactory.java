package org.openmbee.flexo.mms.sso.service;

import javax.net.SocketFactory;
import javax.net.ssl.SSLContext;
import javax.net.ssl.SSLEngine;
import javax.net.ssl.SSLSocketFactory;
import javax.net.ssl.TrustManager;
import javax.net.ssl.X509ExtendedTrustManager;
import java.io.IOException;
import java.net.InetAddress;
import java.net.Socket;
import java.security.GeneralSecurityException;
import java.security.cert.X509Certificate;

/**
 * TLS socket factory that accepts any certificate and hostname, used by JNDI LDAP only when
 * {@code ldap.insecure_skip_tls_verify} is set. JNDI instantiates it through the static {@link #getDefault()}.
 */
public class InsecureLdapSocketFactory extends SSLSocketFactory {

    private static final InsecureLdapSocketFactory INSTANCE = new InsecureLdapSocketFactory();

    private final SSLSocketFactory delegate;

    private InsecureLdapSocketFactory() {
        try {
            SSLContext context = SSLContext.getInstance("TLS");
            context.init(null, new TrustManager[]{new AcceptAllTrustManager()}, null);
            delegate = context.getSocketFactory();
        } catch (GeneralSecurityException e) {
            throw new IllegalStateException("Cannot create insecure LDAP socket factory", e);
        }
    }

    public static SocketFactory getDefault() {
        return INSTANCE;
    }

    @Override
    public String[] getDefaultCipherSuites() { return delegate.getDefaultCipherSuites(); }

    @Override
    public String[] getSupportedCipherSuites() { return delegate.getSupportedCipherSuites(); }

    @Override
    public Socket createSocket() throws IOException { return delegate.createSocket(); }

    @Override
    public Socket createSocket(Socket s, String host, int port, boolean autoClose) throws IOException {
        return delegate.createSocket(s, host, port, autoClose);
    }

    @Override
    public Socket createSocket(String host, int port) throws IOException {
        return delegate.createSocket(host, port);
    }

    @Override
    public Socket createSocket(String host, int port, InetAddress localHost, int localPort) throws IOException {
        return delegate.createSocket(host, port, localHost, localPort);
    }

    @Override
    public Socket createSocket(InetAddress host, int port) throws IOException {
        return delegate.createSocket(host, port);
    }

    @Override
    public Socket createSocket(InetAddress address, int port, InetAddress localAddress, int localPort)
            throws IOException {
        return delegate.createSocket(address, port, localAddress, localPort);
    }

    /**
     * Extends X509ExtendedTrustManager so JSSE does not wrap it with its own hostname check, which would still
     * run because JNDI requests LDAPS endpoint identification.
     */
    private static final class AcceptAllTrustManager extends X509ExtendedTrustManager {
        @Override
        public void checkClientTrusted(X509Certificate[] chain, String authType, Socket socket) {
            // accept all: opt-in troubleshooting mode
        }

        @Override
        public void checkServerTrusted(X509Certificate[] chain, String authType, Socket socket) {
            // accept all: opt-in troubleshooting mode
        }

        @Override
        public void checkClientTrusted(X509Certificate[] chain, String authType, SSLEngine engine) {
            // accept all: opt-in troubleshooting mode
        }

        @Override
        public void checkServerTrusted(X509Certificate[] chain, String authType, SSLEngine engine) {
            // accept all: opt-in troubleshooting mode
        }

        @Override
        public void checkClientTrusted(X509Certificate[] chain, String authType) {
            // accept all: opt-in troubleshooting mode
        }

        @Override
        public void checkServerTrusted(X509Certificate[] chain, String authType) {
            // accept all: opt-in troubleshooting mode
        }

        @Override
        public X509Certificate[] getAcceptedIssuers() {
            return new X509Certificate[0];
        }
    }
}

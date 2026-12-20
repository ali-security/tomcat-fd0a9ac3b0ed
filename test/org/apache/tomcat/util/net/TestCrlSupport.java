/*
 * Licensed to the Apache Software Foundation (ASF) under one or more
 * contributor license agreements.  See the NOTICE file distributed with
 * this work for additional information regarding copyright ownership.
 * The ASF licenses this file to You under the Apache License, Version 2.0
 * (the "License"); you may not use this file except in compliance with
 * the License.  You may obtain a copy of the License at
 *
 *      http://www.apache.org/licenses/LICENSE-2.0
 *
 * Unless required by applicable law or agreed to in writing, software
 * distributed under the License is distributed on an "AS IS" BASIS,
 * WITHOUT WARRANTIES OR CONDITIONS OF ANY KIND, either express or implied.
 * See the License for the specific language governing permissions and
 * limitations under the License.
 */
package org.apache.tomcat.util.net;

import java.io.BufferedReader;
import java.io.ByteArrayInputStream;
import java.io.File;
import java.io.FileReader;
import java.io.IOException;
import java.security.KeyFactory;
import java.security.KeyStore;
import java.security.PrivateKey;
import java.security.cert.Certificate;
import java.security.cert.CertificateFactory;
import java.security.spec.PKCS8EncodedKeySpec;
import java.util.ArrayList;
import java.util.Collection;
import java.util.List;

import javax.net.ssl.HttpsURLConnection;
import javax.net.ssl.KeyManager;
import javax.net.ssl.KeyManagerFactory;
import javax.net.ssl.SSLContext;
import javax.net.ssl.TrustManager;

import org.junit.Assert;
import org.junit.Assume;
import org.junit.Before;
import org.junit.Test;
import org.junit.runner.RunWith;
import org.junit.runners.Parameterized;
import org.junit.runners.Parameterized.Parameter;
import org.junit.runners.Parameterized.Parameters;

import org.apache.catalina.Context;
import org.apache.catalina.LifecycleException;
import org.apache.catalina.LifecycleState;
import org.apache.catalina.connector.Connector;
import org.apache.catalina.core.AprLifecycleListener;
import org.apache.catalina.core.StandardServer;
import org.apache.catalina.startup.Tomcat;
import org.apache.catalina.startup.TomcatBaseTest;
import org.apache.tomcat.jni.Library;
import org.apache.tomcat.util.buf.ByteChunk;
import org.apache.tomcat.util.codec.binary.Base64;
import org.apache.tomcat.util.net.SSLHostConfigCertificate.Type;
import org.apache.tomcat.util.net.openssl.OpenSSLImplementation;

/**
 * Tests that a CRL configured on a connector is applied consistently by every TLS implementation, regardless of
 * whether the server certificate is provided via a key store or via PEM files.
 * <p>
 * The OpenSSL based implementation used to configure the CRL only when the server certificate and key were supplied
 * as PEM files, so with a key store the CRL was silently dropped and every revoked client certificate was accepted.
 * <p>
 * The certificates and CRL used here are issued by a dedicated test CA, see keystore-info.txt.
 */
@RunWith(Parameterized.class)
public class TestCrlSupport extends TomcatBaseTest {

    private static final String SSL_DIR = "test/org/apache/tomcat/util/net/";
    private static final String LOCALHOST_JKS = SSL_DIR + "localhost.jks";
    private static final String LOCALHOST_CERT_PEM = SSL_DIR + "localhost-cert.pem";
    private static final String LOCALHOST_KEY_PEM = SSL_DIR + "localhost-key.pem";
    private static final String JKS_PASS = "changeit";

    private static final String CRL_CA_CERT_PEM = SSL_DIR + "crl-ca-cert.pem";
    private static final String CRL_PEM = SSL_DIR + "crl-ca-crl.pem";
    private static final String CLIENT_VALID_PEM = SSL_DIR + "user-crl-valid.pem";
    private static final String CLIENT_REVOKED_PEM = SSL_DIR + "user-crl-revoked.pem";

    private static final String JSSE_IMPLEMENTATION = "org.apache.tomcat.util.net.jsse.JSSEImplementation";
    private static final String OPENSSL_IMPLEMENTATION = "org.apache.tomcat.util.net.openssl.OpenSSLImplementation";

    /**
     * How the server certificate is provided.
     */
    public enum StoreType {
        KEYSTORE,
        PEM
    }

    @Parameters(name = "{0} with OpenSSL trust {2}, server certificate from {4}")
    public static Collection<Object[]> parameters() {
        List<Object[]> parameterSets = new ArrayList<>();
        for (StoreType storeType : StoreType.values()) {
            parameterSets.add(new Object[] { "JSSE", Boolean.FALSE, Boolean.FALSE, JSSE_IMPLEMENTATION, storeType });
            parameterSets.add(new Object[] { "OpenSSL", Boolean.TRUE, Boolean.TRUE, OPENSSL_IMPLEMENTATION, storeType });
            if (storeType == StoreType.KEYSTORE) {
                /*
                 * The OpenSSL implementation only uses the JSSE trust store configuration when the server certificate
                 * is also provided via JSSE configuration (a key store).
                 */
                parameterSets.add(new Object[] { "OpenSSL", Boolean.TRUE, Boolean.FALSE, OPENSSL_IMPLEMENTATION,
                        storeType });
            }
        }
        return parameterSets;
    }

    @Parameter(0)
    public String connectorName;

    @Parameter(1)
    public boolean useOpenSSL;

    @Parameter(2)
    public boolean useOpenSSLTrust;

    @Parameter(3)
    public String sslImplementationName;

    @Parameter(4)
    public StoreType serverCertificateStoreType;


    @Before
    @Override
    public void setUp() throws Exception {
        super.setUp();

        Tomcat tomcat = getTomcatInstance();

        Connector connector = tomcat.getConnector();
        connector.setSecure(true);
        Assert.assertTrue(connector.setProperty("SSLEnabled", "true"));

        SSLHostConfig sslHostConfig = new SSLHostConfig();
        SSLHostConfigCertificate certificate = new SSLHostConfigCertificate(sslHostConfig, Type.UNDEFINED);
        sslHostConfig.addCertificate(certificate);
        connector.addSslHostConfig(sslHostConfig);

        sslHostConfig.setSslProtocol("tls");
        // Use TLSv1.2 so a rejected client certificate always fails the handshake
        sslHostConfig.setProtocols(Constants.SSL_PROTO_TLSv1_2);
        sslHostConfig.setCertificateVerification("required");

        // Server certificate (issued by the standard test CA)
        if (serverCertificateStoreType == StoreType.KEYSTORE) {
            certificate.setCertificateKeystoreFile(new File(LOCALHOST_JKS).getAbsolutePath());
        } else {
            certificate.setCertificateFile(new File(LOCALHOST_CERT_PEM).getAbsolutePath());
            certificate.setCertificateKeyFile(new File(LOCALHOST_KEY_PEM).getAbsolutePath());
        }

        // Client certificate trust (the CRL test CA)
        if (useOpenSSLTrust) {
            sslHostConfig.setCaCertificateFile(new File(CRL_CA_CERT_PEM).getAbsolutePath());
        } else {
            KeyStore trustStore = KeyStore.getInstance(KeyStore.getDefaultType());
            trustStore.load(null, null);
            trustStore.setCertificateEntry("ca", loadPem(CRL_CA_CERT_PEM).getCertificates().get(0));
            sslHostConfig.setTrustStore(trustStore);
        }

        // The CRL revokes the user-crl-revoked certificate
        sslHostConfig.setCertificateRevocationListFile(new File(CRL_PEM).getAbsolutePath());

        // No file system docBase required
        Context ctx = tomcat.addContext("", null);
        Tomcat.addServlet(ctx, "simple", new TesterSupport.SimpleServlet());
        ctx.addServletMappingDecoded("/", "simple");

        configureSSLImplementation(tomcat);
    }


    /*
     * Control for testRevokedClientCertificateIsRejected(). A client certificate that is not revoked must be
     * accepted.
     */
    @Test
    public void testValidClientCertificateIsAccepted() throws Exception {
        /*
         * With a server certificate from a key store, OpenSSLContext only loads the CA certificates for OpenSSL trust
         * configuration via setCACertificate() when the server certificate is a PEM file, so no client certificate
         * can be verified in this configuration. This is unrelated to the CRL configuration.
         */
        Assume.assumeFalse("OpenSSL trust configuration is only loaded for PEM server certificates",
                useOpenSSL && useOpenSSLTrust && serverCertificateStoreType == StoreType.KEYSTORE);
        configureClient(CLIENT_VALID_PEM);

        startAndCheckConnector();

        ByteChunk res = getUrl("https://localhost:" + getPort() + "/");
        Assert.assertEquals("OK", res.toString());
    }


    /*
     * A client certificate listed in the configured CRL must be rejected. With a server certificate from a key store,
     * the OpenSSL based implementations used to skip the CRL configuration entirely and accepted the revoked
     * certificate.
     */
    @Test
    public void testRevokedClientCertificateIsRejected() throws Exception {
        configureClient(CLIENT_REVOKED_PEM);

        startAndCheckConnector();

        if (useOpenSSLTrust) {
            Assume.assumeTrue("Tomcat Native " + Library.TCN_MAJOR_VERSION + "." + Library.TCN_MINOR_VERSION + "." +
                    Library.TCN_PATCH_VERSION + " does not enforce CRLs configured for OpenSSL (1.2.17 or later is required)",
                    isNativeCrlEnforced());
        }

        ByteChunk res = null;
        try {
            res = getUrl("https://localhost:" + getPort() + "/");
        } catch (IOException expected) {
            // Expected. The TLS handshake failed as the client certificate has been revoked.
        }
        Assert.assertNull("Revoked client certificate was accepted", res);
    }


    /*
     * The configured CRL must never be silently ignored. With a server certificate from a key store, the OpenSSL based
     * implementations used to skip the CRL configuration entirely so even a CRL file that does not exist was accepted.
     * Unlike testRevokedClientCertificateIsRejected(), this does not depend on the Tomcat Native version enforcing the
     * CRL.
     */
    @Test
    public void testMissingCrlFileIsNotIgnored() throws Exception {
        if (useOpenSSL && useOpenSSLTrust) {
            Assume.assumeTrue("Tomcat Native " + Library.TCN_MAJOR_VERSION + "." + Library.TCN_MINOR_VERSION + "." +
                    Library.TCN_PATCH_VERSION + " does not report CRLs configured for OpenSSL that fail to load " +
                    "(1.2.17 or later is required)", isNativeCrlEnforced());
        }
        Tomcat tomcat = getTomcatInstance();
        Connector connector = tomcat.getConnector();
        SSLHostConfig sslHostConfig = connector.findSslHostConfigs()[0];
        sslHostConfig.setCertificateRevocationListFile(
                new File(SSL_DIR + "crl-does-not-exist.pem").getAbsolutePath());

        if (useOpenSSL && !connector.getProtocolHandlerClassName().contains("Apr")) {
            /*
             * The NIO/NIO2 connectors continue after an OpenSSL context fails to initialise (the failure is only
             * logged) and then use the destroyed native context, so initialise the OpenSSL context directly rather
             * than via the connector. Tomcat is started without TLS so that the native library is initialised.
             */
            Assert.assertTrue(connector.setProperty("SSLEnabled", "false"));
            tomcat.start();

            SSLHostConfigCertificate certificate = sslHostConfig.getCertificates(true).iterator().next();
            SSLUtil sslUtil = new OpenSSLImplementation().getSSLUtil(certificate);
            // As configured by AbstractJsseEndpoint.createSSLContext()
            sslHostConfig.setEnabledProtocols(sslUtil.getEnabledProtocols());
            sslHostConfig.setEnabledCiphers(sslUtil.getEnabledCiphers());
            KeyManager[] keyManagers = sslUtil.getKeyManagers();
            TrustManager[] trustManagers;
            try {
                trustManagers = sslUtil.getTrustManagers();
            } catch (IOException expected) {
                // Expected with JSSE trust configuration. The CRL is loaded by the JSSE trust manager.
                Assert.assertFalse("The CRL should only be loaded by the trust manager with JSSE trust configuration",
                        useOpenSSLTrust);
                return;
            }
            Assert.assertTrue("The JSSE trust manager did not reject the missing CRL file", useOpenSSLTrust);

            org.apache.tomcat.util.net.SSLContext sslContext = sslUtil.createSSLContext(null);
            try {
                // OpenSSLContext.init() logs and swallows initialisation failures
                sslContext.init(keyManagers, trustManagers, null);
                Long openSslContext = sslHostConfig.getOpenSslContext();
                Assert.assertTrue("The missing CRL file was ignored",
                        openSslContext == null || openSslContext.longValue() == 0);
            } finally {
                sslContext.destroy();
            }
            return;
        }

        try {
            tomcat.start();
        } catch (LifecycleException expected) {
            // Expected if a connector initialisation failure stops Tomcat
        }
        Assert.assertNotEquals("The missing CRL file was ignored", LifecycleState.STARTED, connector.getState());
    }


    /*
     * Tomcat Native only enforces the CRLs configured via SSLContext.setCARevocation() from 1.2.17 onwards. Earlier
     * versions load the CRLs into a separate store that is not used to verify certificates.
     */
    private static boolean isNativeCrlEnforced() {
        if (Library.TCN_MAJOR_VERSION != 1) {
            return Library.TCN_MAJOR_VERSION > 1;
        }
        if (Library.TCN_MINOR_VERSION != 2) {
            return Library.TCN_MINOR_VERSION > 2;
        }
        return Library.TCN_PATCH_VERSION >= 17;
    }


    /*
     * Tomcat Native versions before 1.2.22 crash the JVM in libcrypto when a CRL is configured for OpenSSL (BZ 63500)
     * so the OpenSSL variants can only be tested with a fixed Tomcat Native.
     */
    private static void assumeNativeCrlSupported() {
        Assume.assumeTrue("Tomcat Native is not available", AprLifecycleListener.isAprAvailable());
        boolean supported;
        if (Library.TCN_MAJOR_VERSION != 1) {
            supported = Library.TCN_MAJOR_VERSION > 1;
        } else if (Library.TCN_MINOR_VERSION != 2) {
            supported = Library.TCN_MINOR_VERSION > 2;
        } else {
            supported = Library.TCN_PATCH_VERSION >= 22;
        }
        Assume.assumeTrue("Tomcat Native " + Library.TCN_MAJOR_VERSION + "." + Library.TCN_MINOR_VERSION + "." +
                Library.TCN_PATCH_VERSION + " crashes when a CRL is configured for OpenSSL (BZ 63500, 1.2.22 or " +
                "later is required)", supported);
    }


    private void startAndCheckConnector() throws Exception {
        Tomcat tomcat = getTomcatInstance();
        tomcat.start();
        Assert.assertEquals(LifecycleState.STARTED, tomcat.getConnector().getState());
        if (useOpenSSL) {
            // Ensure the OpenSSL context was successfully initialised
            Long openSslContext = tomcat.getConnector().findSslHostConfigs()[0].getOpenSslContext();
            Assert.assertNotNull(openSslContext);
            Assert.assertNotEquals(0, openSslContext.longValue());
        }
    }


    private void configureSSLImplementation(Tomcat tomcat) {
        Connector connector = tomcat.getConnector();
        if (connector.getProtocolHandlerClassName().contains("Apr")) {
            // The APR/native connector always uses OpenSSL and TomcatBaseTest has already added the
            // AprLifecycleListener
            Assume.assumeTrue("The APR/native connector only supports OpenSSL", useOpenSSL);
            // The APR/native connector only supports PEM files for the server certificate and the trusted CAs
            Assume.assumeTrue("The APR/native connector only supports OpenSSL trust configuration", useOpenSSLTrust);
            Assume.assumeTrue("The APR/native connector only supports PEM server certificates",
                    serverCertificateStoreType == StoreType.PEM);
            assumeNativeCrlSupported();
            return;
        }
        if (useOpenSSL) {
            AprLifecycleListener listener = new AprLifecycleListener();
            Assume.assumeTrue("Tomcat Native is not available", AprLifecycleListener.isAprAvailable());
            listener.setSSLRandomSeed("/dev/urandom");
            StandardServer server = (StandardServer) tomcat.getServer();
            server.addLifecycleListener(listener);
            assumeNativeCrlSupported();
        }
        Assert.assertTrue(connector.setProperty("sslImplementationName", sslImplementationName));
    }


    private static void configureClient(String clientPem) throws Exception {
        PemContent pemContent = loadPem(clientPem);
        KeyStore keyStore = KeyStore.getInstance(KeyStore.getDefaultType());
        keyStore.load(null, null);
        keyStore.setKeyEntry("client", pemContent.getPrivateKey(), JKS_PASS.toCharArray(),
                pemContent.getCertificates().toArray(new Certificate[0]));
        KeyManagerFactory kmf = KeyManagerFactory.getInstance(KeyManagerFactory.getDefaultAlgorithm());
        kmf.init(keyStore, JKS_PASS.toCharArray());

        SSLContext sc = SSLContext.getInstance(Constants.SSL_PROTO_TLSv1_2);
        sc.init(kmf.getKeyManagers(), TesterSupport.getTrustManagers(), null);
        HttpsURLConnection.setDefaultSSLSocketFactory(sc.getSocketFactory());
    }


    /*
     * Minimal PEM parser for the test files (X509 certificates and unencrypted PKCS#8 RSA private keys).
     */
    private static PemContent loadPem(String path) throws Exception {
        PemContent result = new PemContent();
        try (BufferedReader in = new BufferedReader(new FileReader(path))) {
            String type = null;
            StringBuilder content = null;
            String line;
            while ((line = in.readLine()) != null) {
                if (line.startsWith("-----BEGIN ")) {
                    type = line.substring("-----BEGIN ".length(), line.length() - 5).trim();
                    content = new StringBuilder();
                } else if (line.startsWith("-----END ")) {
                    byte[] der = Base64.decodeBase64(content.toString());
                    if ("CERTIFICATE".equals(type)) {
                        CertificateFactory factory = CertificateFactory.getInstance("X.509");
                        result.certificates.add(factory.generateCertificate(new ByteArrayInputStream(der)));
                    } else if ("PRIVATE KEY".equals(type)) {
                        result.privateKey = KeyFactory.getInstance("RSA").generatePrivate(
                                new PKCS8EncodedKeySpec(der));
                    }
                    type = null;
                    content = null;
                } else if (content != null) {
                    content.append(line.trim());
                }
            }
        }
        return result;
    }


    private static class PemContent {
        private final List<Certificate> certificates = new ArrayList<>();
        private PrivateKey privateKey;

        public List<Certificate> getCertificates() {
            return certificates;
        }

        public PrivateKey getPrivateKey() {
            return privateKey;
        }
    }
}

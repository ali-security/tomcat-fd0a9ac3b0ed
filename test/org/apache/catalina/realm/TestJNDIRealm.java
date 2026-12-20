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
package org.apache.catalina.realm;

import java.lang.reflect.Field;
import java.security.MessageDigest;
import java.security.NoSuchAlgorithmException;
import java.security.Principal;
import java.util.Hashtable;

import javax.naming.AuthenticationException;
import javax.naming.NamingEnumeration;
import javax.naming.NamingException;
import javax.naming.directory.Attributes;
import javax.naming.directory.BasicAttributes;
import javax.naming.directory.DirContext;
import javax.naming.directory.InitialDirContext;
import javax.naming.directory.SearchControls;
import javax.naming.directory.SearchResult;

import org.junit.Assert;
import org.junit.BeforeClass;
import org.junit.Test;

import org.apache.catalina.Context;
import org.apache.catalina.LifecycleException;
import org.apache.naming.NameParserImpl;
import org.apache.tomcat.unittest.TesterContext;
import org.apache.tomcat.util.security.MD5Encoder;
import org.easymock.EasyMock;

public class TestJNDIRealm {

    private static final String ALGORITHM = "MD5";

    private static final String USER = "test-user";
    private static final String PASSWORD = "test-password";
    private static final String REALM = "test-realm";

    private static final String NONCE = "test-nonce";
    private static final String HA2 = "test-md5a2";
    public static final String USER_PASSWORD_ATTR = "test-pwd";

    private static final String USER_PATTERN = "cn={0},ou=people";
    private static final String USER_DN = "cn=" + USER + ",ou=people";
    private static final String AUTHENTICATION_GSSAPI = "GSSAPI";
    private static final String AUTHENTICATION_EXTERNAL = "EXTERNAL";
    private static final String AUTHENTICATION_NONE = "none";
    private static final String AUTHENTICATION_SIMPLE = "simple";

    private static MessageDigest md5Helper;

    @BeforeClass
    public static void setupClass() throws Exception {
        md5Helper = MessageDigest.getInstance(ALGORITHM);
    }

    @Test
    public void testAuthenticateWithoutUserPassword() throws Exception {
        // GIVEN
        JNDIRealm realm = buildRealm(PASSWORD);

        // WHEN
        String expectedResponse =
                MD5Encoder.encode(md5Helper.digest((ha1() + ":" + NONCE + ":" + HA2).getBytes()));
        Principal principal =
                realm.authenticate(USER, expectedResponse, NONCE, null, null, null, REALM, HA2);

        // THEN
        Assert.assertNull(principal);
    }

    @Test
    public void testAuthenticateWithUserPassword() throws Exception {
        // GIVEN
        JNDIRealm realm = buildRealm(PASSWORD);
        realm.setUserPassword(USER_PASSWORD_ATTR);

        // WHEN
        String expectedResponse =
                MD5Encoder.encode(md5Helper.digest((ha1() + ":" + NONCE + ":" + HA2).getBytes()));
        Principal principal =
                realm.authenticate(USER, expectedResponse, NONCE, null, null, null, REALM, HA2);

        // THEN
        Assert.assertTrue(principal instanceof GenericPrincipal);
        Assert.assertEquals(PASSWORD, ((GenericPrincipal)principal).getPassword());
    }

    @Test
    public void testAuthenticateWithUserPasswordAndCredentialHandler() throws Exception {
        // GIVEN
        JNDIRealm realm = buildRealm(ha1());
        realm.setCredentialHandler(buildCredentialHandler());
        realm.setUserPassword(USER_PASSWORD_ATTR);

        // WHEN
        String expectedResponse =
                MD5Encoder.encode(md5Helper.digest((ha1() + ":" + NONCE + ":" + HA2).getBytes()));
        Principal principal =
                realm.authenticate(USER, expectedResponse, NONCE, null, null, null, REALM, HA2);

        // THEN
        Assert.assertTrue(principal instanceof GenericPrincipal);
        Assert.assertEquals(ha1(), ((GenericPrincipal)principal).getPassword());
    }


    /*
     * HttpServletRequest.login(String, String) with authentication="GSSAPI"
     * must validate the provided password with a bind as the user rather than
     * with a GSSAPI SASL bind that ignores it.
     */
    @Test
    public void testAuthenticateGssapiBindAsUserInvalidPassword() throws Exception {
        // GIVEN
        TesterBindDirContext dirContext = new TesterBindDirContext(AUTHENTICATION_GSSAPI);
        JNDIRealm realm = buildBindRealm(dirContext);

        // WHEN
        Principal principal = realm.authenticate(USER, "wrong-password");

        // THEN
        Assert.assertTrue(dirContext.isBound());
        Assert.assertEquals(AUTHENTICATION_SIMPLE, dirContext.getBindAuthentication());
        Assert.assertNull(principal);
        assertEnvironmentRestored(dirContext, AUTHENTICATION_GSSAPI);
    }


    @Test
    public void testAuthenticateGssapiBindAsUserValidPassword() throws Exception {
        // GIVEN
        TesterBindDirContext dirContext = new TesterBindDirContext(AUTHENTICATION_GSSAPI);
        JNDIRealm realm = buildBindRealm(dirContext);

        // WHEN
        Principal principal = realm.authenticate(USER, PASSWORD);

        // THEN
        Assert.assertTrue(dirContext.isBound());
        Assert.assertEquals(AUTHENTICATION_SIMPLE, dirContext.getBindAuthentication());
        Assert.assertTrue(principal instanceof GenericPrincipal);
        Assert.assertEquals(USER, principal.getName());
        assertEnvironmentRestored(dirContext, AUTHENTICATION_GSSAPI);
    }


    @Test
    public void testBindAsUserGssapiInvalidPassword() throws Exception {
        // GIVEN
        TesterBindDirContext dirContext = new TesterBindDirContext(AUTHENTICATION_GSSAPI);
        JNDIRealm realm = buildBindRealm(dirContext);
        JNDIRealm.User user = new JNDIRealm.User(USER, USER_DN, null, null, null);

        // WHEN
        boolean validated = realm.bindAsUser(dirContext, user, "wrong-password");

        // THEN
        Assert.assertTrue(dirContext.isBound());
        Assert.assertEquals(AUTHENTICATION_SIMPLE, dirContext.getBindAuthentication());
        Assert.assertFalse(validated);
        assertEnvironmentRestored(dirContext, AUTHENTICATION_GSSAPI);
    }


    /*
     * HttpServletRequest.login(String, String) with a SASL mechanism other
     * than GSSAPI (here EXTERNAL, which authenticates with the TLS client
     * certificate of the server) must validate the provided password with a
     * simple bind as the user rather than with a SASL bind that ignores it.
     */
    @Test
    public void testAuthenticateExternalBindAsUserInvalidPassword() throws Exception {
        // GIVEN
        TesterBindDirContext dirContext = new TesterBindDirContext(AUTHENTICATION_EXTERNAL);
        JNDIRealm realm = buildBindRealm(dirContext);

        // WHEN
        Principal principal = realm.authenticate(USER, "wrong-password");

        // THEN
        Assert.assertTrue(dirContext.isBound());
        Assert.assertEquals(AUTHENTICATION_SIMPLE, dirContext.getBindAuthentication());
        Assert.assertNull(principal);
        assertEnvironmentRestored(dirContext, AUTHENTICATION_EXTERNAL);
    }


    @Test
    public void testAuthenticateExternalBindAsUserValidPassword() throws Exception {
        // GIVEN
        TesterBindDirContext dirContext = new TesterBindDirContext(AUTHENTICATION_EXTERNAL);
        JNDIRealm realm = buildBindRealm(dirContext);

        // WHEN
        Principal principal = realm.authenticate(USER, PASSWORD);

        // THEN
        Assert.assertTrue(dirContext.isBound());
        Assert.assertEquals(AUTHENTICATION_SIMPLE, dirContext.getBindAuthentication());
        Assert.assertTrue(principal instanceof GenericPrincipal);
        Assert.assertEquals(USER, principal.getName());
        assertEnvironmentRestored(dirContext, AUTHENTICATION_EXTERNAL);
    }


    @Test
    public void testBindAsUserExternalInvalidPassword() throws Exception {
        // GIVEN
        TesterBindDirContext dirContext = new TesterBindDirContext(AUTHENTICATION_EXTERNAL);
        JNDIRealm realm = buildBindRealm(dirContext);
        JNDIRealm.User user = new JNDIRealm.User(USER, USER_DN, null, null, null);

        // WHEN
        boolean validated = realm.bindAsUser(dirContext, user, "wrong-password");

        // THEN
        Assert.assertTrue(dirContext.isBound());
        Assert.assertEquals(AUTHENTICATION_SIMPLE, dirContext.getBindAuthentication());
        Assert.assertFalse(validated);
        assertEnvironmentRestored(dirContext, AUTHENTICATION_EXTERNAL);
    }


    /*
     * With authentication="none" the JNDI LDAP provider performs an anonymous
     * bind that ignores the configured principal and credentials so the bind
     * as the user must not use it.
     */
    @Test
    public void testAuthenticateNoneBindAsUserInvalidPassword() throws Exception {
        // GIVEN
        TesterBindDirContext dirContext = new TesterBindDirContext(AUTHENTICATION_NONE);
        JNDIRealm realm = buildBindRealm(dirContext);

        // WHEN
        Principal principal = realm.authenticate(USER, "wrong-password");

        // THEN
        Assert.assertTrue(dirContext.isBound());
        Assert.assertEquals(AUTHENTICATION_SIMPLE, dirContext.getBindAuthentication());
        Assert.assertNull(principal);
        assertEnvironmentRestored(dirContext, AUTHENTICATION_NONE);
    }


    @Test
    public void testBindAsUserNoAuthenticationConfigured() throws Exception {
        // GIVEN
        TesterBindDirContext dirContext = new TesterBindDirContext(null);
        JNDIRealm realm = buildBindRealm(dirContext);
        JNDIRealm.User user = new JNDIRealm.User(USER, USER_DN, null, null, null);

        // WHEN
        boolean invalid = realm.bindAsUser(dirContext, user, "wrong-password");
        boolean valid = realm.bindAsUser(dirContext, user, PASSWORD);

        // THEN
        Assert.assertTrue(dirContext.isBound());
        Assert.assertEquals(AUTHENTICATION_SIMPLE, dirContext.getBindAuthentication());
        Assert.assertFalse(invalid);
        Assert.assertTrue(valid);
        assertEnvironmentRestored(dirContext, null);
    }


    private JNDIRealm buildBindRealm(TesterBindDirContext dirContext) throws NoSuchFieldException,
            IllegalAccessException, LifecycleException {
        Context context = new TesterContext();
        JNDIRealm realm = new JNDIRealm();
        realm.setContainer(context);
        realm.setAuthentication(dirContext.getConfiguredAuthentication());
        realm.setUserPattern(USER_PATTERN);

        Field field = JNDIRealm.class.getDeclaredField("context");
        field.setAccessible(true);
        field.set(realm, dirContext);

        realm.start();

        return realm;
    }


    private void assertEnvironmentRestored(TesterBindDirContext dirContext, String expectedAuthentication)
            throws NamingException {
        Hashtable<?,?> environment = dirContext.getEnvironment();
        if (expectedAuthentication == null) {
            Assert.assertFalse(environment.containsKey(javax.naming.Context.SECURITY_AUTHENTICATION));
        } else {
            Assert.assertEquals(expectedAuthentication, environment.get(javax.naming.Context.SECURITY_AUTHENTICATION));
        }
        Assert.assertFalse(environment.containsKey(javax.naming.Context.SECURITY_PRINCIPAL));
        Assert.assertFalse(environment.containsKey(javax.naming.Context.SECURITY_CREDENTIALS));
    }


    private JNDIRealm buildRealm(String password) throws javax.naming.NamingException,
            NoSuchFieldException, IllegalAccessException, LifecycleException {
        Context context = new TesterContext();
        JNDIRealm realm = new JNDIRealm();
        realm.setContainer(context);
        realm.setUserSearch("");

        Field field = JNDIRealm.class.getDeclaredField("context");
        field.setAccessible(true);
        field.set(realm, mockDirContext(mockSearchResults(password)));

        realm.start();

        return realm;
    }

    private MessageDigestCredentialHandler buildCredentialHandler()
            throws NoSuchAlgorithmException {
        MessageDigestCredentialHandler credentialHandler = new MessageDigestCredentialHandler();
        credentialHandler.setAlgorithm(ALGORITHM);
        return credentialHandler;
    }

    private NamingEnumeration<SearchResult> mockSearchResults(String password)
            throws NamingException {
        @SuppressWarnings("unchecked")
        NamingEnumeration<SearchResult> searchResults =
        EasyMock.createNiceMock(NamingEnumeration.class);
        EasyMock.expect(Boolean.valueOf(searchResults.hasMore()))
                .andReturn(Boolean.TRUE)
                .andReturn(Boolean.FALSE)
                .andReturn(Boolean.TRUE)
                .andReturn(Boolean.FALSE);
        EasyMock.expect(searchResults.next())
                .andReturn(new SearchResult("ANY RESULT", "",
                        new BasicAttributes(USER_PASSWORD_ATTR, password)))
                .times(2);
        EasyMock.replay(searchResults);
        return searchResults;
    }

    private DirContext mockDirContext(NamingEnumeration<SearchResult> namingEnumeration)
            throws NamingException {
        DirContext dirContext = EasyMock.createNiceMock(InitialDirContext.class);
        EasyMock.expect(dirContext.search(EasyMock.anyString(), EasyMock.anyString(),
                        EasyMock.anyObject(SearchControls.class)))
                .andReturn(namingEnumeration)
                .times(2);
        EasyMock.expect(dirContext.getNameParser(""))
                .andReturn(new NameParserImpl()).times(2);
        EasyMock.expect(dirContext.getNameInNamespace())
                .andReturn("ANY NAME")
                .times(2);
        EasyMock.replay(dirContext);
        return dirContext;
    }

    private String ha1() {
        String a1 = USER + ":" + REALM + ":" + PASSWORD;
        return MD5Encoder.encode(md5Helper.digest(a1.getBytes()));
    }


    /*
     * Simulates the bind performed by the JNDI LDAP provider. Only a simple
     * bind (the provider's default when no mechanism is configured and a
     * principal is present) validates the configured principal and
     * credentials. Any other mechanism - a SASL mechanism such as GSSAPI
     * (Kerberos credentials of the server) or EXTERNAL (TLS client certificate
     * of the server), or "none" (anonymous bind) - ignores the configured
     * principal and credentials, so it always succeeds.
     */
    private static class TesterBindDirContext extends InitialDirContext {

        private final Hashtable<String,Object> environment = new Hashtable<>();
        private final String configuredAuthentication;
        private volatile boolean bound = false;
        private volatile Object bindAuthentication = null;

        TesterBindDirContext(String configuredAuthentication) throws NamingException {
            super(true);
            this.configuredAuthentication = configuredAuthentication;
            // As configured by JNDIRealm.getDirectoryContextEnvironment()
            if (configuredAuthentication != null) {
                environment.put(javax.naming.Context.SECURITY_AUTHENTICATION, configuredAuthentication);
            }
        }

        public String getConfiguredAuthentication() {
            return configuredAuthentication;
        }

        public boolean isBound() {
            return bound;
        }

        public Object getBindAuthentication() {
            return bindAuthentication;
        }

        @Override
        public Hashtable<?,?> getEnvironment() {
            return new Hashtable<>(environment);
        }

        @Override
        public Object addToEnvironment(String propName, Object propVal) {
            return environment.put(propName, propVal);
        }

        @Override
        public Object removeFromEnvironment(String propName) {
            return environment.remove(propName);
        }

        @Override
        public Attributes getAttributes(String name, String[] attrIds) throws NamingException {
            bound = true;
            bindAuthentication = environment.get(javax.naming.Context.SECURITY_AUTHENTICATION);
            if (bindAuthentication == null || AUTHENTICATION_SIMPLE.equalsIgnoreCase(bindAuthentication.toString())) {
                if (!USER_DN.equals(environment.get(javax.naming.Context.SECURITY_PRINCIPAL)) ||
                        !PASSWORD.equals(environment.get(javax.naming.Context.SECURITY_CREDENTIALS))) {
                    throw new AuthenticationException("[LDAP: error code 49 - Invalid Credentials]");
                }
            }
            return new BasicAttributes(true);
        }

        @Override
        public void close() {
            // NO-OP
        }
    }
}

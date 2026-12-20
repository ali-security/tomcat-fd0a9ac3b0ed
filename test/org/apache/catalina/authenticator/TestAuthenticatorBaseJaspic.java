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
package org.apache.catalina.authenticator;

import java.io.IOException;
import java.util.ArrayList;
import java.util.Collections;
import java.util.HashMap;
import java.util.List;
import java.util.Map;
import java.util.concurrent.CopyOnWriteArrayList;
import java.util.concurrent.atomic.AtomicBoolean;

import javax.security.auth.Subject;
import javax.security.auth.callback.Callback;
import javax.security.auth.callback.CallbackHandler;
import javax.security.auth.callback.UnsupportedCallbackException;
import javax.security.auth.message.AuthException;
import javax.security.auth.message.AuthStatus;
import javax.security.auth.message.MessageInfo;
import javax.security.auth.message.MessagePolicy;
import javax.security.auth.message.callback.CallerPrincipalCallback;
import javax.security.auth.message.config.AuthConfigFactory;
import javax.security.auth.message.config.AuthConfigProvider;
import javax.security.auth.message.config.ServerAuthConfig;
import javax.security.auth.message.module.ServerAuthModule;
import javax.servlet.ServletException;
import javax.servlet.http.HttpServlet;
import javax.servlet.http.HttpServletRequest;
import javax.servlet.http.HttpServletResponse;

import org.junit.After;
import org.junit.Assert;
import org.junit.Before;
import org.junit.Test;

import org.apache.catalina.Context;
import org.apache.catalina.authenticator.jaspic.SimpleAuthConfigProvider;
import org.apache.catalina.startup.TesterServlet;
import org.apache.catalina.startup.Tomcat;
import org.apache.catalina.startup.TomcatBaseTest;
import org.apache.tomcat.util.buf.ByteChunk;
import org.apache.tomcat.util.descriptor.web.LoginConfig;

/**
 * Tests for the Jakarta Authentication (JASPIC) handling in
 * {@link AuthenticatorBase}.
 */
public class TestAuthenticatorBaseJaspic extends TomcatBaseTest {

    private static final String MODULE_KEY = "org.apache.catalina.authenticator.jaspic.ServerAuthModule.1";

    private static final String USER_HEADER = "X-Test-User";

    // One entry for each ServerAuthModule that was initialised
    private static final List<String> INITIALISED_MODULES = new CopyOnWriteArrayList<>();
    // The context path of each ServerAuthModule that cleaned a Subject
    private static final List<String> CLEANED_SUBJECT_CONTEXTS = new CopyOnWriteArrayList<>();

    private final List<String> registrationIDs = new ArrayList<>();


    @Before
    public void clearRecords() {
        INITIALISED_MODULES.clear();
        CLEANED_SUBJECT_CONTEXTS.clear();
    }


    @After
    public void removeRegistrations() {
        for (String registrationID : registrationIDs) {
            AuthConfigFactory.getFactory().removeRegistration(registrationID);
        }
        registrationIDs.clear();
    }


    /*
     * CVE-2024-52316. A ServerAuthContext that fails with an exception
     * without setting an HTTP status code must not result in a successful
     * (200) response.
     */
    @Test
    public void testValidateRequestAuthException() throws Exception {
        registerDefaultProvider(TesterServerAuthModuleException.class);

        Tomcat tomcat = getTomcatInstance();
        Context ctx = tomcat.addContext("", null);
        Tomcat.addServlet(ctx, "servlet", new TesterServlet());
        ctx.addServletMappingDecoded("/", "servlet");

        tomcat.start();

        ByteChunk bc = new ByteChunk();
        int rc = getUrl("http://localhost:" + getPort() + "/", bc, null);

        Assert.assertEquals(HttpServletResponse.SC_INTERNAL_SERVER_ERROR, rc);
        Assert.assertNotEquals("OK", bc.toString());
    }


    /*
     * CVE-2026-75973. When several web applications share the default
     * SimpleAuthConfigProvider, each one must use its own ServerAuthConfig
     * (and therefore its own ServerAuthModule instances) rather than the one
     * created for the first web application to authenticate a request.
     */
    @Test
    public void testDefaultProviderUsesServerAuthConfigOfEachContext() throws Exception {
        registerDefaultProvider(TesterServerAuthModuleContext.class);

        Tomcat tomcat = getTomcatInstance();
        addContext(tomcat, "/a", new TesterServlet());
        addContext(tomcat, "/b", new TesterServlet());

        tomcat.start();

        // The first request initialises JASPIC for /a
        Assert.assertEquals(HttpServletResponse.SC_OK, doRequest("/a", "userA"));
        // /b must use its own ServerAuthModule, not the one bound to /a
        Assert.assertEquals(HttpServletResponse.SC_OK, doRequest("/b", "userB"));
        Assert.assertEquals(HttpServletResponse.SC_OK, doRequest("/a", "userA"));
        Assert.assertEquals(HttpServletResponse.SC_OK, doRequest("/b", "userB"));
    }


    /*
     * The ServerAuthConfig, and with it the ServerAuthModule instances, is
     * created once per web application and then re-used, for requests that
     * are authenticated by the Authenticator and for calls to
     * HttpServletRequest.authenticate().
     */
    @Test
    public void testServerAuthConfigCreatedOncePerContext() throws Exception {
        registerDefaultProvider(TesterServerAuthModuleContext.class);

        Tomcat tomcat = getTomcatInstance();
        addContext(tomcat, "/a", new TesterAuthenticateServlet());
        addContext(tomcat, "/b", new TesterAuthenticateServlet());

        tomcat.start();

        for (int i = 0; i < 3; i++) {
            Assert.assertEquals(HttpServletResponse.SC_OK, doRequest("/a", "userA"));
            Assert.assertEquals(HttpServletResponse.SC_OK, doRequest("/b", "userB"));
        }

        // One ServerAuthConfig (and one ServerAuthModule) per web application
        Assert.assertEquals(2, INITIALISED_MODULES.size());
    }


    /*
     * HttpServletRequest.logout() must clean the Subject with the
     * ServerAuthConfig of the web application.
     */
    @Test
    public void testLogoutUsesServerAuthConfigOfContext() throws Exception {
        registerDefaultProvider(TesterServerAuthModuleContext.class);

        Tomcat tomcat = getTomcatInstance();
        addContext(tomcat, "/a", new TesterServlet());
        addContext(tomcat, "/b", new TesterLogoutServlet());

        tomcat.start();

        Assert.assertEquals(HttpServletResponse.SC_OK, doRequest("/a", "userA"));
        Assert.assertEquals(HttpServletResponse.SC_OK, doRequest("/b", "userB"));

        Assert.assertEquals(Collections.singletonList("/b"), CLEANED_SUBJECT_CONTEXTS);
    }


    /*
     * A change of the provider registration must be picked up by the
     * Authenticator even though it caches the ServerAuthConfig.
     */
    @Test
    public void testProviderRegistrationChange() throws Exception {
        registerDefaultProvider(TesterServerAuthModuleContext.class);

        Tomcat tomcat = getTomcatInstance();
        addContext(tomcat, "/a", new TesterServlet());

        tomcat.start();

        Assert.assertEquals(HttpServletResponse.SC_OK, doRequest("/a", "userA"));

        // Replace the default registration
        registerDefaultProvider(TesterServerAuthModuleDeny.class);

        Assert.assertEquals(HttpServletResponse.SC_FORBIDDEN, doRequest("/a", "userA"));
    }


    /*
     * If the provider cannot create a ServerAuthConfig the request fails with
     * a 500 response and the ServerAuthConfig is created again for the next
     * request.
     */
    @Test
    public void testServerAuthConfigFailureIsRetried() throws Exception {
        Map<String,String> properties = new HashMap<>();
        properties.put(MODULE_KEY, TesterServerAuthModuleContext.class.getName());
        registerDefaultProvider(new TesterFailOnceAuthConfigProvider(properties));

        Tomcat tomcat = getTomcatInstance();
        addContext(tomcat, "/a", new TesterServlet());

        tomcat.start();

        ByteChunk bc = new ByteChunk();
        int rc = getUrl("http://localhost:" + getPort() + "/a/", bc, createHeaders("userA"), null);
        Assert.assertEquals(HttpServletResponse.SC_INTERNAL_SERVER_ERROR, rc);
        Assert.assertFalse(bc.toString(), bc.toString().contains("Exception"));

        Assert.assertEquals(HttpServletResponse.SC_OK, doRequest("/a", "userA"));
    }


    private void addContext(Tomcat tomcat, String contextPath, HttpServlet servlet) {
        Context ctx = tomcat.addContext(contextPath, null);
        Tomcat.addServlet(ctx, "servlet", servlet);
        ctx.addServletMappingDecoded("/", "servlet");
        // Each web application has its own Authenticator
        ctx.setLoginConfig(new LoginConfig("NONE", null, null, null));
        ctx.getPipeline().addValve(new NonLoginAuthenticator());
    }


    private int doRequest(String contextPath, String user) throws IOException {
        ByteChunk bc = new ByteChunk();
        int rc = getUrl("http://localhost:" + getPort() + contextPath + "/", bc, createHeaders(user), null);
        if (rc == HttpServletResponse.SC_OK) {
            Assert.assertEquals("OK", bc.toString());
        }
        return rc;
    }


    private static Map<String,List<String>> createHeaders(String user) {
        Map<String,List<String>> reqHeaders = new HashMap<>();
        reqHeaders.put(USER_HEADER, Collections.singletonList(user));
        return reqHeaders;
    }


    private void registerDefaultProvider(Class<? extends ServerAuthModule> moduleClass) {
        Map<String,String> properties = new HashMap<>();
        properties.put(MODULE_KEY, moduleClass.getName());
        registerDefaultProvider(new SimpleAuthConfigProvider(properties, null));
    }


    private void registerDefaultProvider(AuthConfigProvider provider) {
        String registrationID = AuthConfigFactory.getFactory().registerConfigProvider(provider, null, null, "Test");
        if (!registrationIDs.contains(registrationID)) {
            registrationIDs.add(registrationID);
        }
    }


    /*
     * Binds itself to the web application (context path) of the first request
     * it validates and only authenticates requests for that web application.
     * The user name from the request header is passed to the CallbackHandler
     * the module was initialised with.
     */
    public static class TesterServerAuthModuleContext implements ServerAuthModule {

        private CallbackHandler handler;
        private volatile String contextPath;

        @Override
        public void initialize(MessagePolicy requestPolicy, MessagePolicy responsePolicy,
                CallbackHandler handler, @SuppressWarnings("rawtypes") Map options) throws AuthException {
            this.handler = handler;
            INITIALISED_MODULES.add(toString());
        }

        @SuppressWarnings("rawtypes")
        @Override
        public Class[] getSupportedMessageTypes() {
            return new Class[] { HttpServletRequest.class, HttpServletResponse.class };
        }

        @Override
        public AuthStatus validateRequest(MessageInfo messageInfo, Subject clientSubject, Subject serviceSubject)
                throws AuthException {
            HttpServletRequest request = (HttpServletRequest) messageInfo.getRequestMessage();
            HttpServletResponse response = (HttpServletResponse) messageInfo.getResponseMessage();

            synchronized (this) {
                if (contextPath == null) {
                    contextPath = request.getContextPath();
                }
            }

            String user = request.getHeader(USER_HEADER);
            if (user != null && contextPath.equals(request.getContextPath())) {
                CallerPrincipalCallback cpc = new CallerPrincipalCallback(clientSubject, user);
                try {
                    handler.handle(new Callback[] { cpc });
                } catch (IOException | UnsupportedCallbackException e) {
                    AuthException ae = new AuthException();
                    ae.initCause(e);
                    throw ae;
                }
                return AuthStatus.SUCCESS;
            }

            response.setStatus(HttpServletResponse.SC_FORBIDDEN);
            return AuthStatus.SEND_FAILURE;
        }

        @Override
        public AuthStatus secureResponse(MessageInfo messageInfo, Subject serviceSubject) throws AuthException {
            return AuthStatus.SEND_SUCCESS;
        }

        @Override
        public void cleanSubject(MessageInfo messageInfo, Subject subject) throws AuthException {
            CLEANED_SUBJECT_CONTEXTS.add(contextPath);
        }
    }


    /*
     * Rejects every request.
     */
    public static class TesterServerAuthModuleDeny extends TesterServerAuthModuleContext {

        @Override
        public AuthStatus validateRequest(MessageInfo messageInfo, Subject clientSubject, Subject serviceSubject)
                throws AuthException {
            ((HttpServletResponse) messageInfo.getResponseMessage()).setStatus(HttpServletResponse.SC_FORBIDDEN);
            return AuthStatus.SEND_FAILURE;
        }
    }


    /*
     * Fails to create a ServerAuthConfig on the first call.
     */
    public static class TesterFailOnceAuthConfigProvider extends SimpleAuthConfigProvider {

        private final AtomicBoolean failed = new AtomicBoolean(false);

        public TesterFailOnceAuthConfigProvider(Map<String,String> properties) {
            super(properties, null);
        }

        @Override
        public ServerAuthConfig getServerAuthConfig(String layer, String appContext, CallbackHandler handler)
                throws AuthException {
            if (failed.compareAndSet(false, true)) {
                throw new AuthException();
            }
            return super.getServerAuthConfig(layer, appContext, handler);
        }
    }


    /*
     * Authenticates the request (again) with HttpServletRequest.authenticate().
     */
    public static class TesterAuthenticateServlet extends HttpServlet {

        private static final long serialVersionUID = 1L;

        @Override
        protected void doGet(HttpServletRequest req, HttpServletResponse resp) throws ServletException, IOException {
            if (req.authenticate(resp)) {
                resp.setContentType("text/plain");
                resp.getWriter().print("OK");
            }
        }
    }


    /*
     * Logs the authenticated user out with HttpServletRequest.logout().
     */
    public static class TesterLogoutServlet extends HttpServlet {

        private static final long serialVersionUID = 1L;

        @Override
        protected void doGet(HttpServletRequest req, HttpServletResponse resp) throws ServletException, IOException {
            req.logout();
            resp.setContentType("text/plain");
            resp.getWriter().print("OK");
        }
    }


    public abstract static class TesterServerAuthModuleBase implements ServerAuthModule {

        protected CallbackHandler handler;

        @Override
        public void initialize(MessagePolicy requestPolicy, MessagePolicy responsePolicy,
                CallbackHandler handler, @SuppressWarnings("rawtypes") Map options) throws AuthException {
            this.handler = handler;
        }

        @SuppressWarnings("rawtypes")
        @Override
        public Class[] getSupportedMessageTypes() {
            return new Class[] { HttpServletRequest.class, HttpServletResponse.class };
        }

        @Override
        public AuthStatus secureResponse(MessageInfo messageInfo, Subject serviceSubject) throws AuthException {
            return AuthStatus.SEND_SUCCESS;
        }

        @Override
        public void cleanSubject(MessageInfo messageInfo, Subject subject) throws AuthException {
            // NO-OP
        }
    }


    public static class TesterServerAuthModuleException extends TesterServerAuthModuleBase {

        @Override
        public AuthStatus validateRequest(MessageInfo messageInfo, Subject clientSubject, Subject serviceSubject)
                throws AuthException {
            // Fail without setting an HTTP status code
            throw new AuthException();
        }
    }
}

/*
 *  Licensed to the Apache Software Foundation (ASF) under one or more
 *  contributor license agreements.  See the NOTICE file distributed with
 *  this work for additional information regarding copyright ownership.
 *  The ASF licenses this file to You under the Apache License, Version 2.0
 *  (the "License"); you may not use this file except in compliance with
 *  the License.  You may obtain a copy of the License at
 *
 *      http://www.apache.org/licenses/LICENSE-2.0
 *
 *  Unless required by applicable law or agreed to in writing, software
 *  distributed under the License is distributed on an "AS IS" BASIS,
 *  WITHOUT WARRANTIES OR CONDITIONS OF ANY KIND, either express or implied.
 *  See the License for the specific language governing permissions and
 *  limitations under the License.
 */
package org.apache.catalina.authenticator;

import java.io.IOException;
import java.util.HashMap;
import java.util.Map;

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
import javax.security.auth.message.module.ServerAuthModule;
import javax.servlet.ServletException;
import javax.servlet.http.HttpServlet;
import javax.servlet.http.HttpServletRequest;
import javax.servlet.http.HttpServletResponse;

import org.junit.Assert;
import org.junit.Test;

import org.apache.catalina.Context;
import org.apache.catalina.authenticator.jaspic.SimpleAuthConfigProvider;
import org.apache.catalina.startup.Tomcat;
import org.apache.catalina.startup.TomcatBaseTest;
import org.apache.tomcat.util.buf.ByteChunk;
import org.apache.tomcat.util.descriptor.web.LoginConfig;

/*
 * As per the Jakarta Authentication specification, an AuthException during ServerAuthContext.secureResponse() must
 * result in an internal server error (500) response rather than the unsecured response being sent.
 */
public class TestJaspicSecureResponseFailure extends TomcatBaseTest {

    private static final String SERVER_AUTH_MODULE_KEY =
            "org.apache.catalina.authenticator.jaspic.ServerAuthModule.1";

    /*
     * Request attribute that triggers an AuthException in FailingSecureResponseModule.secureResponse().
     */
    private static final String FAIL_SECURE_RESPONSE_ATTR = "org.apache.catalina.authenticator.failSecureResponse";

    private String registrationId;


    @Test
    public void testSecureResponseFailureInInvoke() throws Exception {
        // secureResponse() called by AuthenticatorBase.invoke() after the servlet has generated the response fails
        SecureResponseServlet servlet = new SecureResponseServlet(false);

        ByteChunk bc = new ByteChunk();
        int rc = doRequest(servlet, bc);

        Assert.assertEquals(HttpServletResponse.SC_INTERNAL_SERVER_ERROR, rc);
        Assert.assertNotEquals("OK", bc.toString());
    }


    @Test
    public void testSecureResponseFailureInAuthenticate() throws Exception {
        // secureResponse() called by AuthenticatorBase.authenticate() (via HttpServletRequest.authenticate()) fails
        SecureResponseServlet servlet = new SecureResponseServlet(true);

        ByteChunk bc = new ByteChunk();
        int rc = doRequest(servlet, bc);

        Assert.assertEquals(Boolean.FALSE, servlet.authenticateResult);
        Assert.assertEquals(HttpServletResponse.SC_INTERNAL_SERVER_ERROR, rc);
        Assert.assertNotEquals("OK", bc.toString());
    }


    private int doRequest(HttpServlet servlet, ByteChunk bc) throws Exception {
        Tomcat tomcat = getTomcatInstance();

        // No file system docBase required
        Context ctx = tomcat.addContext("", null);
        Tomcat.addServlet(ctx, "servlet", servlet);
        ctx.addServletMappingDecoded("/", "servlet");

        // JASPIC is provided by the AuthConfigFactory registration made in setUp()
        ctx.setLoginConfig(new LoginConfig("NONE", null, null, null));
        ctx.getPipeline().addValve(new NonLoginAuthenticator());

        tomcat.start();

        return getUrl("http://localhost:" + getPort() + "/", bc, null);
    }


    @Override
    public void setUp() throws Exception {
        super.setUp();

        Map<String,String> properties = new HashMap<>();
        properties.put(SERVER_AUTH_MODULE_KEY, FailingSecureResponseModule.class.getName());
        registrationId = AuthConfigFactory.getFactory().registerConfigProvider(
                new SimpleAuthConfigProvider(properties, null), "HttpServlet", null, "secureResponse failure test");
    }


    @Override
    public void tearDown() throws Exception {
        try {
            super.tearDown();
        } finally {
            if (registrationId != null) {
                AuthConfigFactory.getFactory().removeRegistration(registrationId);
                registrationId = null;
            }
        }
    }


    private static class SecureResponseServlet extends HttpServlet {

        private static final long serialVersionUID = 1L;

        private final boolean callAuthenticate;

        private volatile Boolean authenticateResult = null;

        SecureResponseServlet(boolean callAuthenticate) {
            this.callAuthenticate = callAuthenticate;
        }

        @Override
        protected void doGet(HttpServletRequest req, HttpServletResponse resp) throws ServletException, IOException {
            req.setAttribute(FAIL_SECURE_RESPONSE_ATTR, Boolean.TRUE);
            if (callAuthenticate) {
                // Only the secureResponse() call made by authenticate() should fail
                try {
                    authenticateResult = Boolean.valueOf(req.authenticate(resp));
                } finally {
                    req.removeAttribute(FAIL_SECURE_RESPONSE_ATTR);
                }
                if (!authenticateResult.booleanValue()) {
                    return;
                }
            }
            // Response is generated but not committed
            resp.setContentType("text/plain");
            resp.getWriter().print("OK");
        }
    }


    public static class FailingSecureResponseModule implements ServerAuthModule {

        private CallbackHandler handler;

        @Override
        public void initialize(MessagePolicy requestPolicy, MessagePolicy responsePolicy, CallbackHandler handler,
                @SuppressWarnings("rawtypes") Map options) throws AuthException {
            this.handler = handler;
        }

        @Override
        public AuthStatus validateRequest(MessageInfo messageInfo, Subject clientSubject, Subject serviceSubject)
                throws AuthException {
            try {
                handler.handle(new Callback[] { new CallerPrincipalCallback(clientSubject, "user") });
            } catch (IOException | UnsupportedCallbackException e) {
                AuthException ae = new AuthException();
                ae.initCause(e);
                throw ae;
            }
            return AuthStatus.SUCCESS;
        }

        @Override
        public AuthStatus secureResponse(MessageInfo messageInfo, Subject serviceSubject) throws AuthException {
            HttpServletRequest request = (HttpServletRequest) messageInfo.getRequestMessage();
            if (request.getAttribute(FAIL_SECURE_RESPONSE_ATTR) != null) {
                throw new AuthException("Simulated secureResponse() failure");
            }
            return AuthStatus.SEND_SUCCESS;
        }

        @Override
        public void cleanSubject(MessageInfo messageInfo, Subject subject) throws AuthException {
            // NO-OP
        }

        @SuppressWarnings("rawtypes")
        @Override
        public Class[] getSupportedMessageTypes() {
            return new Class[] { HttpServletRequest.class, HttpServletResponse.class };
        }
    }
}

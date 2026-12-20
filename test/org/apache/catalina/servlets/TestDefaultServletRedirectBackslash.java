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
package org.apache.catalina.servlets;

import java.io.File;
import java.util.ArrayList;
import java.util.List;

import org.junit.Assert;
import org.junit.Before;
import org.junit.BeforeClass;
import org.junit.Test;

import org.apache.catalina.Context;
import org.apache.catalina.startup.Tomcat;
import org.apache.catalina.startup.TomcatBaseTest;
import org.apache.coyote.ajp.SimpleAjpClient;
import org.apache.coyote.ajp.TesterAjpMessage;

public class TestDefaultServletRedirectBackslash extends TomcatBaseTest {

    /*
     * Needs to be set before CoyoteAdapter is loaded so it applies to the entire test class.
     */
    @BeforeClass
    public static void allowBackslash() {
        System.setProperty("org.apache.catalina.connector.CoyoteAdapter.ALLOW_BACKSLASH", "true");
    }


    @Before
    @Override
    public void setUp() throws Exception {
        super.setUp();

        // CVE-2020-1938: AJP connectors require a secret by default
        getTomcatInstance().getConnector().setProperty("secretRequired", "false");
    }


    /*
     * The HTTP/1.1 connector rejects a raw backslash in the request target so
     * use AJP which passes the request URI through as received.
     */
    @Override
    protected String getProtocol() {
        String protocol = System.getProperty("tomcat.test.protocol");

        // Use NIO by default
        if (protocol == null) {
            protocol = "org.apache.coyote.ajp.AjpNioProtocol";
        } else if (protocol.contains("Nio2")) {
            protocol = "org.apache.coyote.ajp.AjpNio2Protocol";
        } else if (protocol.contains("Apr")) {
            protocol = "org.apache.coyote.ajp.AjpAprProtocol";
        } else {
            protocol = "org.apache.coyote.ajp.AjpNioProtocol";
        }

        return protocol;
    }


    @Test
    public void testRedirectBackslashNotProtocolRelative() throws Exception {
        Tomcat tomcat = getTomcatInstance();

        File appDir = new File("test/webapp");
        Context ctx = tomcat.addContext("", appDir.getAbsolutePath());
        Tomcat.addServlet(ctx, "default", new DefaultServlet());
        ctx.addServletMappingDecoded("/", "default");

        tomcat.start();

        // Raw request URI containing a backslash
        SimpleAjpClient ajpClient = new SimpleAjpClient();
        ajpClient.setPort(getPort());
        ajpClient.setProtocol("HTTP/1.1");
        ajpClient.setUri("//\\jsp");
        ajpClient.connect();

        TesterAjpMessage forwardMessage = ajpClient.createForwardMessage();
        forwardMessage.end();

        TesterAjpMessage responseHeaders = ajpClient.sendMessage(forwardMessage);
        ajpClient.disconnect();

        responseHeaders.processHeader(false);
        // Should be a header message
        Assert.assertEquals(0x04, responseHeaders.readByte());
        Assert.assertEquals(302, responseHeaders.readInt());
        // Reason phrase
        responseHeaders.readString();

        // Only the Location header has a path as its value
        List<String> headerValues = new ArrayList<>();
        int headerCount = responseHeaders.readInt();
        for (int i = 0; i < headerCount; i++) {
            responseHeaders.readHeaderName();
            headerValues.add(responseHeaders.readString());
        }

        for (String headerValue : headerValues) {
            Assert.assertFalse(headerValue,
                    headerValue.startsWith("//") || headerValue.startsWith("/\\"));
        }
        Assert.assertTrue(headerValues.toString(), headerValues.contains("/jsp/"));
    }
}

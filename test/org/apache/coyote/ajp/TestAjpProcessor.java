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
package org.apache.coyote.ajp;

import java.io.IOException;
import java.util.List;
import java.util.concurrent.CopyOnWriteArrayList;

import javax.servlet.http.HttpServlet;
import javax.servlet.http.HttpServletRequest;
import javax.servlet.http.HttpServletResponse;

import org.junit.Assert;
import org.junit.Test;

import org.apache.catalina.Context;
import org.apache.catalina.startup.Tomcat;

public class TestAjpProcessor extends AjpBaseTest {

    /*
     * When a request is rejected before the request body is read, the body packet that the proxy has already sent must
     * not be processed as the start of a new AJP request.
     */
    @Test(timeout = 60000)
    public void testUnreadBodyPacketAfterRejectedRequest() throws Exception {

        Tomcat tomcat = getTomcatInstance();

        // No file system docBase required
        Context ctx = tomcat.addContext("", null);

        RecordingServlet servlet = new RecordingServlet();
        Tomcat.addServlet(ctx, "recording", servlet);
        ctx.addServletMappingDecoded("/", "recording");

        tomcat.start();

        SimpleAjpClient ajpClient = new SimpleAjpClient();
        ajpClient.setPort(getPort());
        ajpClient.connect();

        int bodyLength = 514;
        byte[] body = createInjectedBody(ajpClient, bodyLength);

        // The request is rejected because of the invalid port in the host header
        ajpClient.setMethod("POST");
        ajpClient.setUri("/rejected");
        TesterAjpMessage forwardMessage = ajpClient.createForwardMessage();
        forwardMessage.addHeader("Host", "localhost:x");
        forwardMessage.addHeader("Content-Length", Integer.toString(bodyLength));
        forwardMessage.end();

        TesterAjpMessage responseHeaders = ajpClient.sendMessage(forwardMessage, ajpClient.createBodyMessage(body));
        TestAbstractAjpProcessor.validateResponseHeaders(responseHeaders, 400, "400");
        // Any response body followed by the end of response. The connection is not to be re-used.
        readEndAndCloseMessage(ajpClient);

        // The connection should now be closed without any further messages
        try {
            ajpClient.readMessage();
            Assert.fail("Unexpected message received. The connection should have been closed");
        } catch (IOException expected) {
            // Expected
        }

        Assert.assertFalse("The unread body packet was processed as a request: " + servlet.getUris(),
                servlet.getUris().contains("/injected"));

        ajpClient.disconnect();
    }


    /*
     * When a request is rejected while the request headers are being processed, the Content-Length header may not
     * have been processed so the request body is not swallowed. The body packet that the proxy has already sent must
     * not be processed as the start of a new AJP request.
     */
    @Test(timeout = 60000)
    public void testUnreadBodyPacketAfterRejectedRequestHeaders() throws Exception {

        Tomcat tomcat = getTomcatInstance();
        // Reject the request when the second header (the Content-Length) is processed
        Assert.assertTrue(tomcat.getConnector().setProperty("maxHeaderCount", "1"));

        // No file system docBase required
        Context ctx = tomcat.addContext("", null);

        RecordingServlet servlet = new RecordingServlet();
        Tomcat.addServlet(ctx, "recording", servlet);
        ctx.addServletMappingDecoded("/", "recording");

        tomcat.start();

        SimpleAjpClient ajpClient = new SimpleAjpClient();
        ajpClient.setPort(getPort());
        ajpClient.connect();

        int bodyLength = 514;
        byte[] body = createInjectedBody(ajpClient, bodyLength);

        // The request is rejected because there are too many headers
        ajpClient.setMethod("POST");
        ajpClient.setUri("/rejected");
        TesterAjpMessage forwardMessage = ajpClient.createForwardMessage();
        forwardMessage.addHeader("X-Rejected", "true");
        forwardMessage.addHeader("Content-Length", Integer.toString(bodyLength));
        forwardMessage.end();

        TesterAjpMessage responseHeaders = ajpClient.sendMessage(forwardMessage, ajpClient.createBodyMessage(body));
        TestAbstractAjpProcessor.validateResponseHeaders(responseHeaders, 500, "500");
        // Any response body followed by the end of response. The connection is not to be re-used.
        readEndAndCloseMessage(ajpClient);

        // The connection should now be closed without any further messages
        try {
            ajpClient.readMessage();
            Assert.fail("Unexpected message received. The connection should have been closed");
        } catch (IOException expected) {
            // Expected
        }

        Assert.assertFalse("The unread body packet was processed as a request: " + servlet.getUris(),
                servlet.getUris().contains("/injected"));
        Assert.assertFalse("The rejected request was processed: " + servlet.getUris(),
                servlet.getUris().contains("/rejected"));

        ajpClient.disconnect();
    }


    /*
     * When a request that declares a request body is rejected before the body is read, the processing thread must not
     * block waiting for a body packet that the proxy may never send (e.g. because the end user never provided the
     * request body). The response must be completed and the connection closed without the body being sent.
     */
    @Test(timeout = 60000)
    public void testMissingBodyAfterRejectedRequest() throws Exception {

        Tomcat tomcat = getTomcatInstance();
        // Use a long timeout so a blocked processing thread is clearly detectable
        Assert.assertTrue(tomcat.getConnector().setProperty("connectionTimeout", "30000"));

        // No file system docBase required
        Context ctx = tomcat.addContext("", null);

        RecordingServlet servlet = new RecordingServlet();
        Tomcat.addServlet(ctx, "recording", servlet);
        ctx.addServletMappingDecoded("/", "recording");

        tomcat.start();

        SimpleAjpClient ajpClient = new SimpleAjpClient();
        ajpClient.setPort(getPort());
        ajpClient.connect();

        // The request is rejected because of the invalid port in the host header
        ajpClient.setMethod("POST");
        ajpClient.setUri("/rejected");
        TesterAjpMessage forwardMessage = ajpClient.createForwardMessage();
        forwardMessage.addHeader("Host", "localhost:x");
        forwardMessage.addHeader("Content-Length", "10");
        forwardMessage.end();

        long start = System.nanoTime();

        // Only the request headers are sent. The request body packet is never sent.
        TesterAjpMessage responseHeaders = ajpClient.sendMessage(forwardMessage);
        TestAbstractAjpProcessor.validateResponseHeaders(responseHeaders, 400, "400");
        // Any response body followed by the end of response. The connection is not to be re-used.
        readEndAndCloseMessage(ajpClient);

        // The response must be completed without waiting for the request body
        long durationMillis = (System.nanoTime() - start) / 1000000;
        Assert.assertTrue("The processing thread blocked waiting for the request body for [" + durationMillis + "] ms",
                durationMillis < 10000);

        // The connection should now be closed without any further messages
        try {
            ajpClient.readMessage();
            Assert.fail("Unexpected message received. The connection should have been closed");
        } catch (IOException expected) {
            // Expected
        }

        Assert.assertFalse("The rejected request was processed: " + servlet.getUris(),
                servlet.getUris().contains("/rejected"));

        ajpClient.disconnect();
    }


    /*
     * Build the body of the first body packet so that, if it is read as the next AJP message, it is a valid forward
     * request for /injected. The two byte chunk length (514 = 0x0202) is read as the message type (FORWARD_REQUEST) and
     * the method (GET) and the data that follows is read as the remainder of the forward request.
     */
    private static byte[] createInjectedBody(SimpleAjpClient ajpClient, int bodyLength) {
        ajpClient.setMethod("GET");
        ajpClient.setUri("/injected");
        TesterAjpMessage injectedMessage = ajpClient.createForwardMessage();
        injectedMessage.end();
        byte[] injectedBuffer = injectedMessage.getBuffer();
        // Skip the 4 byte header, the message type and the method
        int injectedLength = injectedMessage.getLen() - 6;
        Assert.assertTrue(injectedLength <= bodyLength);
        byte[] body = new byte[bodyLength];
        System.arraycopy(injectedBuffer, 6, body, 0, injectedLength);
        return body;
    }


    /*
     * Reads any response body chunks followed by the end of response message and checks that the end of response
     * message indicates that the connection is not to be re-used.
     */
    private static void readEndAndCloseMessage(SimpleAjpClient ajpClient) throws IOException {
        TesterAjpMessage message = ajpClient.readMessage();
        byte type = message.getByte();
        // Skip any response body chunks
        while (type == 0x03) {
            message = ajpClient.readMessage();
            type = message.getByte();
        }
        // End of response
        Assert.assertEquals(0x05, type);
        // The connection is not to be re-used
        Assert.assertEquals(0x00, message.getByte());
    }


    static final class RecordingServlet extends HttpServlet {

        private static final long serialVersionUID = 1L;

        private final List<String> uris = new CopyOnWriteArrayList<>();

        @Override
        protected void service(HttpServletRequest req, HttpServletResponse resp) throws IOException {
            uris.add(req.getRequestURI());
            resp.setContentType("text/plain");
            resp.getWriter().print("OK");
        }

        List<String> getUris() {
            return uris;
        }
    }

}

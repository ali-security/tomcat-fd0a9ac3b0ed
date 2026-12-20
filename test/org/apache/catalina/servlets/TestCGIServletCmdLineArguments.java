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
import java.nio.charset.StandardCharsets;
import java.nio.file.Files;
import java.util.HashMap;
import java.util.Map;

import org.junit.Assert;
import org.junit.Assume;
import org.junit.BeforeClass;
import org.junit.Test;

import org.apache.catalina.Context;
import org.apache.catalina.Wrapper;
import org.apache.catalina.startup.ExpandWar;
import org.apache.catalina.startup.Tomcat;
import org.apache.catalina.startup.TomcatBaseTest;
import org.apache.tomcat.util.buf.ByteChunk;
import org.apache.tomcat.util.compat.JrePlatform;

/**
 * Tests for the handling of the CGI script command line arguments that are
 * generated from the query string (RFC 3875, section 4.4).
 * <p>
 * When the CGI Servlet runs on Windows, Java passes the command line arguments
 * to the OS in a manner that allows characters such as <code>&amp;</code> to
 * break out of the argument and execute arbitrary commands (CVE-2019-0232).
 * Command line arguments are therefore disabled by default and, when enabled,
 * each argument must match the configured encoded (RFC 3875) and decoded
 * (platform dependent) patterns else the request is rejected without the
 * script being executed.
 */
public class TestCGIServletCmdLineArguments extends TomcatBaseTest {

    private static final String SCRIPT_FILE = "args.sh";
    private static final String CGI_PATH_PREFIX = "WEB-INF/cgi";
    private static final String CGI_MARKER = "CGI-EXECUTED";

    /*
     * The default decoded pattern used on Windows.
     */
    private static final String WINDOWS_DECODED_PATTERN = "[a-zA-Z0-9\\Q-_.\\/:\\E]+";

    private static final String SCRIPT =
            "#!/bin/sh" + "\n" +
            "echo \"Content-Type: text/plain\"" + "\n" +
            "echo \"\"" + "\n" +
            "echo \"" + CGI_MARKER + "\"" + "\n" +
            "echo \"ARGC=[$#]\"" + "\n" +
            "for arg in \"$@\"; do echo \"ARG=[$arg]\"; done" + "\n";

    private File tempDocBase;


    /*
     * Allow the characters used by the RFC 3875 encoded argument tests through
     * the HTTP layer so they reach the CGI Servlet. Needs to be set before
     * HttpParser is loaded so it applies to the entire test class.
     */
    @BeforeClass
    public static void allowRequestTargetCharacters() {
        System.setProperty("tomcat.util.http.parser.HttpParser.requestTargetAllow", "|{}");
    }


    @Override
    public void setUp() throws Exception {
        super.setUp();
        tempDocBase = Files.createTempDirectory(getTemporaryDirectory().toPath(), "cgi").toFile();
        File cgiDir = new File(tempDocBase, CGI_PATH_PREFIX);
        Assert.assertTrue(cgiDir.mkdirs());
        File script = new File(cgiDir, SCRIPT_FILE);
        Files.write(script.toPath(), SCRIPT.getBytes(StandardCharsets.ISO_8859_1));
        Assert.assertTrue(script.isFile());
    }


    @Override
    public void tearDown() throws Exception {
        try {
            super.tearDown();
        } finally {
            ExpandWar.deleteDir(tempDocBase, false);
        }
    }


    /*
     * Command line arguments are disabled by default so the query string must
     * not be passed to the script.
     */
    @Test
    public void testCmdLineArgumentsDisabledByDefault() throws Exception {
        Assume.assumeFalse(JrePlatform.IS_WINDOWS);
        startCgiServlet(null);

        String body = doRequest("?foo+bar", 200);
        Assert.assertTrue(body, body.contains(CGI_MARKER));
        Assert.assertTrue(body, body.contains("ARGC=[0]"));
        Assert.assertFalse(body, body.contains("ARG=["));
    }


    /*
     * The exploit: with command line arguments enabled, an argument that
     * contains a Windows command separator must be rejected and the script
     * must not be executed.
     */
    @Test
    public void testDecodedArgumentWithCommandSeparatorIsRejected() throws Exception {
        Map<String,String> params = new HashMap<>();
        params.put("enableCmdLineArguments", "true");
        params.put("cmdLineArgumentsDecoded", WINDOWS_DECODED_PATTERN);
        startCgiServlet(params);

        doRejectedRequest("?%26dir");
        doRejectedRequest("?&dir");
        doRejectedRequest("?foo+%26calc.exe");
        doRejectedRequest("?%22%26calc.exe");
        doRejectedRequest("?a%20b");
    }


    /*
     * Arguments that match the decoded pattern must still be passed to the
     * script.
     */
    @Test
    public void testDecodedArgumentMatchingPatternIsAccepted() throws Exception {
        Assume.assumeFalse(JrePlatform.IS_WINDOWS);
        Map<String,String> params = new HashMap<>();
        params.put("enableCmdLineArguments", "true");
        params.put("cmdLineArgumentsDecoded", WINDOWS_DECODED_PATTERN);
        startCgiServlet(params);

        String body = doRequest("?foo+a-b_c.d/e:f+C%3A%5Cdir", 200);
        Assert.assertTrue(body, body.contains(CGI_MARKER));
        Assert.assertTrue(body, body.contains("ARGC=[3]"));
        Assert.assertTrue(body, body.contains("ARG=[foo]"));
        Assert.assertTrue(body, body.contains("ARG=[a-b_c.d/e:f]"));
        Assert.assertTrue(body, body.contains("ARG=[C:\\dir]"));
    }


    /*
     * ".*" disables the decoded check.
     */
    @Test
    public void testDecodedPatternAllowAny() throws Exception {
        Assume.assumeFalse(JrePlatform.IS_WINDOWS);
        Map<String,String> params = new HashMap<>();
        params.put("enableCmdLineArguments", "true");
        params.put("cmdLineArgumentsDecoded", ".*");
        startCgiServlet(params);

        String body = doRequest("?%26dir", 200);
        Assert.assertTrue(body, body.contains(CGI_MARKER));
        Assert.assertTrue(body, body.contains("ARGC=[1]"));
        Assert.assertTrue(body, body.contains("ARG=[&dir]"));
    }


    /*
     * On Windows the decoded pattern is restricted by default.
     */
    @Test
    public void testDecodedArgumentDefaultOnWindows() throws Exception {
        Assume.assumeTrue(JrePlatform.IS_WINDOWS);
        Map<String,String> params = new HashMap<>();
        params.put("enableCmdLineArguments", "true");
        startCgiServlet(params);

        doRejectedRequest("?%26dir");
        doRejectedRequest("?&dir");
        doRejectedRequest("?%22%26calc.exe");
    }


    /*
     * The encoded form of each argument is limited by default to the values
     * permitted by RFC 3875.
     */
    @Test
    public void testEncodedArgumentNotAllowedByRfcIsRejected() throws Exception {
        Map<String,String> params = new HashMap<>();
        params.put("enableCmdLineArguments", "true");
        params.put("cmdLineArgumentsDecoded", ".*");
        startCgiServlet(params);

        doRejectedRequest("?foo|calc");
        doRejectedRequest("?foo+%5B%5D+[bar]");
        doRejectedRequest("?{bar}");
    }


    /*
     * The encoded pattern is configurable.
     */
    @Test
    public void testEncodedArgumentCustomPattern() throws Exception {
        Assume.assumeFalse(JrePlatform.IS_WINDOWS);
        Map<String,String> params = new HashMap<>();
        params.put("enableCmdLineArguments", "true");
        params.put("cmdLineArgumentsEncoded", "[a-z]+");
        startCgiServlet(params);

        doRejectedRequest("?abc+123");

        String body = doRequest("?abc+def", 200);
        Assert.assertTrue(body, body.contains(CGI_MARKER));
        Assert.assertTrue(body, body.contains("ARGC=[2]"));
        Assert.assertTrue(body, body.contains("ARG=[abc]"));
        Assert.assertTrue(body, body.contains("ARG=[def]"));
    }


    private void doRejectedRequest(String query) throws Exception {
        String body = doRequest(query, 404);
        Assert.assertFalse("The CGI script was executed for [" + query +
                "]. Response body was [" + body + "]", body.contains(CGI_MARKER));
    }


    private String doRequest(String query, int expectedStatus) throws Exception {
        ByteChunk responseBody = new ByteChunk();
        int rc = getUrl("http://localhost:" + getPort() + "/cgi-bin/" + SCRIPT_FILE + query,
                responseBody, null);
        String body = toString(responseBody);
        Assert.assertEquals("Unexpected status for [" + query + "]. Response body was [" +
                body + "]", expectedStatus, rc);
        return body;
    }


    private void startCgiServlet(Map<String,String> initParams) throws Exception {
        Tomcat tomcat = getTomcatInstance();
        Context ctxt = tomcat.addContext("", tempDocBase.getAbsolutePath());
        // The CGI servlet is a restricted servlet
        ctxt.setPrivileged(true);

        Wrapper w = Tomcat.addServlet(ctxt, "cgi", CGIServlet.class.getName());
        w.addInitParameter("cgiPathPrefix", CGI_PATH_PREFIX);
        w.addInitParameter("executable", "/bin/sh");
        if (initParams != null) {
            for (Map.Entry<String,String> entry : initParams.entrySet()) {
                w.addInitParameter(entry.getKey(), entry.getValue());
            }
        }
        w.setLoadOnStartup(1);
        ctxt.addServletMappingDecoded("/cgi-bin/*", "cgi");

        tomcat.start();
    }


    private static String toString(ByteChunk bc) {
        if (bc.getBytes() == null) {
            return "";
        }
        return new String(bc.getBytes(), bc.getStart(), bc.getLength(), StandardCharsets.ISO_8859_1);
    }
}

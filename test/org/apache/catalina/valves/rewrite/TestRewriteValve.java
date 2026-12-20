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
package org.apache.catalina.valves.rewrite;

import java.io.BufferedReader;
import java.io.File;
import java.io.IOException;
import java.io.OutputStream;
import java.io.Reader;
import java.net.HttpURLConnection;
import java.net.URL;
import java.net.URLDecoder;
import java.nio.charset.StandardCharsets;
import java.nio.file.Files;
import java.util.HashMap;
import java.util.List;
import java.util.Map;
import java.util.concurrent.atomic.AtomicInteger;

import javax.servlet.ServletException;
import javax.servlet.http.HttpServletRequest;
import javax.servlet.http.HttpServletResponse;

import org.junit.Assert;
import org.junit.Test;

import org.apache.catalina.Context;
import org.apache.catalina.Wrapper;
import org.apache.catalina.servlets.DefaultServlet;
import org.apache.catalina.startup.TesterServlet;
import org.apache.catalina.startup.Tomcat;
import org.apache.catalina.startup.TomcatBaseTest;
import org.apache.juli.logging.LogFactory;
import org.apache.tomcat.util.buf.ByteChunk;

/*
 * Implementation note:
 *
 * A number of these tests involve the rewrite valve returning a HTTP Location
 * header that include un-encoded UTF-8 bytes. How the HTTP client handles these
 * depends on the default character encoding configured for the JVM running the
 * test. The tests expect the client to be configured with UTF-8 as the default
 * encoding. Use of any other encoding is likely to lead to test failures.
 */
public class TestRewriteValve extends TomcatBaseTest {

    @Test
    public void testNoRewrite() throws Exception {
        doTestRewrite("", "/a/%255A", "/a/%255A");
    }

    @Test
    public void testBackslashPercentSign() throws Exception {
        doTestRewrite("RewriteRule ^(.*) /a/\\%5A", "/", "/a/%5A");
    }

    @Test
    public void testNoopRewrite() throws Exception {
        doTestRewrite("RewriteRule ^(.*) $1", "/a/%255A", "/a/%255A");
    }

    @Test
    public void testPathRewrite() throws Exception {
        doTestRewrite("RewriteRule ^/b(.*) /a$1", "/b/%255A", "/a/%255A");
    }

    @Test
    public void testNonNormalizedPathRewrite() throws Exception {
        doTestRewrite("RewriteRule ^/b/(.*) /b/../a/$1", "/b/%255A", "/b/../a/%255A");
    }

    @Test
    public void testChainMatch() throws Exception {
        // The first rule matches so the chained (second) rule is applied to the result
        doTestRewrite("RewriteRule ^/a(.*) /b$1 [C]\n" +
                "RewriteRule ^/b(.*) /c$1", "/a/x", "/c/x");
    }

    @Test
    public void testChainHeadNoMatch() throws Exception {
        // The first rule does not match so the whole chain, including the
        // terminal rule that would otherwise match, must be skipped. If the
        // terminal rule were incorrectly applied the request would be rewritten
        // to /W/x.
        doTestRewrite("RewriteRule ^/never(.*) /c$1 [C]\n" +
                "RewriteRule ^/c(.*) /W$1", "/c/x", "/c/x");
    }

    @Test
    public void testChainMiddleNoMatch() throws Exception {
        // The first rule matches but the second (chained) rule does not, so the
        // rest of the chain, including the terminal rule, must be skipped and
        // the result of the first rule is retained. If the terminal rule were
        // incorrectly applied the request would be rewritten to /W/y.
        doTestRewrite("RewriteRule ^/a(.*) /c$1 [C]\n" +
                "RewriteRule ^/nomatch(.*) /x$1 [C]\n" +
                "RewriteRule ^/c(.*) /W$1", "/a/y", "/c/y");
    }

    @Test
    public void testChainNoTerminalRuleNoMatch() throws Exception {
        // The first rule does not match and every remaining rule is part of the
        // chain (there is no terminal rule). The whole chain must be skipped. If
        // the remaining chained rule were incorrectly applied the request would
        // be rewritten to /W/x.
        doTestRewrite("RewriteRule ^/never(.*) /c$1 [C]\n" +
                "RewriteRule ^/c(.*) /W$1 [C]", "/c/x", "/c/x");
    }

    @Test
    public void testNextRestartsFromFirstRule() throws Exception {
        // The [N] flag must restart processing from the first rule. The first
        // rule only matches the result of the second rule. If processing were
        // restarted from the second rule the first rule would never be applied
        // and the request would end at /c/b.
        doTestRewrite("RewriteRule ^/c/b(.*)$ /W/b$1 [L]\n" +
                "RewriteRule ^/c/a(.*)$ /c/b$1 [N]", "/c/a", "/W/b");
    }

    @Test(timeout = 30000)
    public void testRewriteRuleNextLoopIsBounded() throws Exception {
        // Two next rules [N] rewriting back and forth, never reaching a
        // state at which rewriting stops by itself
        String config = "RewriteRule ^/c/x$ /c/y [N]\n" + "RewriteRule ^/c/y$ /c/x [N]\n";

        // Rewriting must stop after a bounded number of rounds and the
        // request must complete. It must fail closed rather than be
        // dispatched with a URL that the remaining rules have not seen.
        Assert.assertEquals(500, doTestNextRounds(config, "/c/x"));
    }

    @Test(timeout = 30000)
    public void testRewriteRuleNextSelfMatchIsBounded() throws Exception {
        // A next rule [N] at index 0 that matches its own output. The rule
        // is applied again on every round and the URL never changes.
        String config = "RewriteRule ^/c/(.*)$ /c/$1 [N]\n";

        CountingServlet.COUNT.set(0);
        Assert.assertEquals(500, doTestNextRounds(config, "/c/x"));
        // Failing closed means the request is not passed to the servlet
        Assert.assertEquals(0, CountingServlet.COUNT.get());
    }

    private static final String NEXT_THEN_FORBIDDEN =
            "RewriteRule ^/c/a/(.*)$ /c/$1 [N]\n" + "RewriteRule ^/c/secret$ - [F]\n";

    @Test(timeout = 30000)
    public void testRewriteRuleNextWithinBoundThenForbidden() throws Exception {
        // The next rule converges, needing one round per path segment, and
        // the later forbidden rule applies to the final URL
        Assert.assertEquals(403, doTestNextRounds(NEXT_THEN_FORBIDDEN, "/c/" + repeat("a/", 10) + "secret"));
    }

    @Test(timeout = 30000)
    public void testRewriteRuleNextBeyondBoundDoesNotBypassForbidden() throws Exception {
        // Beyond the bound the request must not reach the servlet with a
        // URL that the forbidden rule has not been applied to
        Assert.assertEquals(500, doTestNextRounds(NEXT_THEN_FORBIDDEN, "/c/" + repeat("a/", 1100) + "secret"));
    }

    private static String repeat(String s, int count) {
        StringBuilder sb = new StringBuilder(s.length() * count);
        for (int i = 0; i < count; i++) {
            sb.append(s);
        }
        return sb.toString();
    }

    private int doTestNextRounds(String config, String path) throws Exception {
        Tomcat tomcat = getTomcatInstance();

        // No file system docBase required
        Context ctx = tomcat.addContext("", null);

        RewriteValve rewriteValve = new RewriteValve();
        ctx.getPipeline().addValve(rewriteValve);
        rewriteValve.setConfiguration(config);

        Tomcat.addServlet(ctx, "counting", new CountingServlet());
        ctx.addServletMappingDecoded("/c/*", "counting");

        tomcat.start();

        ByteChunk res = new ByteChunk();
        return getUrl("http://localhost:" + getPort() + path, res, null, null);
    }

    public static class CountingServlet extends TesterServlet {
        private static final long serialVersionUID = 1L;

        static final AtomicInteger COUNT = new AtomicInteger();

        @Override
        protected void doGet(HttpServletRequest req, HttpServletResponse resp)
                throws ServletException, IOException {
            COUNT.incrementAndGet();
            super.doGet(req, resp);
        }
    }

    @Test
    public void testRedirectTrailingQuestionMarkDiscardsQueryString() throws Exception {
        // A trailing '?' in the substitution discards the original query
        // string and must not appear in the redirect location.
        // Disable the following of redirects for this test only
        boolean originalValue = HttpURLConnection.getFollowRedirects();
        HttpURLConnection.setFollowRedirects(false);
        try {
            doTestRedirect("RewriteRule ^/from/a$ /to/b? [R]", "/redirect/from/a?je=2", "/redirect/to/b",
                    302);
        } finally {
            HttpURLConnection.setFollowRedirects(originalValue);
        }
    }

    @Test(timeout = 30000)
    public void testParseReadErrorDoesNotLoop() throws Exception {
        RewriteValve rewriteValve = new RewriteValve() {
            {
                containerLog = LogFactory.getLog(TestRewriteValve.class);
            }
        };
        // A reader that always fails must not cause parse() to loop forever
        BufferedReader reader = new BufferedReader(new Reader() {
            @Override
            public int read(char[] cbuf, int off, int len) throws IOException {
                throw new IOException("Simulated read failure");
            }

            @Override
            public void close() throws IOException {
                // NO-OP
            }
        });
        rewriteValve.parse(reader);
        Assert.assertEquals("", rewriteValve.getConfiguration());
    }

    // BZ 57863
    @Test
    public void testRewriteMap01() throws Exception {
        doTestRewrite("RewriteMap mapa org.apache.catalina.valves.rewrite.TesterRewriteMapA\n" +
                "RewriteRule /b/(.*).html$ /c/${mapa:$1}", "/b/a.html", "/c/aa");
    }

    @Test
    public void testRewriteMap02() throws Exception {
        doTestRewrite("RewriteMap mapa org.apache.catalina.valves.rewrite.TesterRewriteMapA\n" +
                "RewriteRule /b/(.*).html$ /c/${mapa:$1|dd}", "/b/x.html", "/c/dd");
    }

    @Test
    public void testRewriteServerVar() throws Exception {
        doTestRewrite("RewriteRule /b/(.*).html$ /c%{SERVLET_PATH}", "/b/x.html", "/c/b/x.html");
    }

    @Test
    public void testRewriteEnvVarAndServerVar() throws Exception {
        System.setProperty("some_variable", "something");
        doTestRewrite("RewriteRule /b/(.*).html$ /c/%{ENV:some_variable}%{SERVLET_PATH}",
                "/b/x.html", "/c/something/b/x.html");
    }

    @Test
    public void testRewriteServerVarAndEnvVar() throws Exception {
        System.setProperty("some_variable", "something");
        doTestRewrite("RewriteRule /b/(.*).html$ /c%{SERVLET_PATH}/%{ENV:some_variable}",
                "/b/x.html", "/c/b/x.html/something");
    }

    @Test
    public void testRewriteMissingCurlyBraceOnVar() throws Exception {
        try {
            doTestRewrite("RewriteRule /b/(.*).html$ /c%_{SERVLET_PATH}", "/b/x.html", "/c");
            Assert.fail("IAE expected.");
        } catch (java.lang.IllegalArgumentException e) {
            // expected as %_{ is invalid
        }
    }

    @Test
    public void testRewriteMissingCurlyBraceOnMapper() throws Exception {
        try {
            doTestRewrite("RewriteRule /b/(.*).html$ /c$_{SERVLET_PATH}", "/b/x.html", "/c");
            Assert.fail("IAE expected.");
        } catch (java.lang.IllegalArgumentException e) {
            // expected as $_{ is invalid
        }
    }

    // https://bz.apache.org/bugzilla/show_bug.cgi?id=60013
    public void testRewriteWithEncoding02() throws Exception {
        doTestRewrite("RewriteRule ^/b/(.*)$ /c/?param=$1 [L]",
                "/b/%E5%9C%A8%E7%BA%BF%E6%B5%8B%E8%AF%95", "/c/", "param=\u5728\u7EBF\u6D4B\u8BD5");
    }

    @Test
    public void testNonAsciiPath() throws Exception {
        doTestRewrite("RewriteRule ^/b/(.*) /c/$1", "/b/%E5%9C%A8%E7%BA%BF%E6%B5%8B%E8%AF%95",
                "/c/%E5%9C%A8%E7%BA%BF%E6%B5%8B%E8%AF%95");
    }

    @Test
    public void testNonAsciiPathRedirect() throws Exception {
        doTestRewrite("RewriteRule ^/b/(.*) /c/$1 [R]",
                "/b/%E5%9C%A8%E7%BA%BF%E6%B5%8B%E8%AF%95",
                "/c/%E5%9C%A8%E7%BA%BF%E6%B5%8B%E8%AF%95");
    }

    @Test
    public void testQueryStringTargetOnly() throws Exception {
        doTestRewrite("RewriteRule ^/b/(.*) /c/$1?je=2", "/b/id=1", "/c/id=1", "je=2");
    }

    @Test
    public void testQueryStringTargetOnlyQSA() throws Exception {
        doTestRewrite("RewriteRule ^/b/(.*) /c/$1?je=2 [QSA]", "/b/id=1", "/c/id=1", "je=2");
    }

    @Test
    public void testQueryStringTargetOnlyQS() throws Exception {
        doTestRewrite("RewriteRule ^/b/(.*) /c?$1", "/b/id=1", "/c", "id=1");
    }

    @Test
    public void testQueryStringTargetOnlyQSAQS() throws Exception {
        doTestRewrite("RewriteRule ^/b/(.*) /c?$1 [QSA]", "/b/id=1", "/c", "id=1");
    }

    @Test
    public void testQueryStringSourceOnly() throws Exception {
        doTestRewrite("RewriteRule ^/b/(.*) /c/$1", "/b/d?id=1", "/c/d", "id=1");
    }

    @Test
    public void testQueryStringSourceOnlyQSA() throws Exception {
        doTestRewrite("RewriteRule ^/b/(.*) /c/$1 [QSA]", "/b/d?id=1", "/c/d", "id=1");
    }

    @Test
    public void testQueryStringSourceAndTarget() throws Exception {
        doTestRewrite("RewriteRule ^/b/(.*) /c/$1?id=1", "/b/d?je=2", "/c/d", "id=1");
    }

    @Test
    public void testQueryStringSourceAndTargetQSA() throws Exception {
        doTestRewrite("RewriteRule ^/b/(.*) /c/$1?id=1 [QSA]", "/b/d?je=2", "/c/d", "id=1&je=2");
    }

    @Test
    public void testQueryStringEncoded01() throws Exception {
        doTestRewrite("RewriteCond %{QUERY_STRING} a=(.*)\nRewriteRule ^/b.*$ /%1", "/b?a=c", "/c", "a=c");
    }

    @Test
    public void testQueryStringEncoded02() throws Exception {
        doTestRewrite("RewriteCond %{QUERY_STRING} a=(.*)\nRewriteRule ^/b.*$ /z/%1", "/b?a=%2e%2e%2fc%2faAbB",
                "/z/%2e%2e%2fc%2faAbB", "a=%2e%2e%2fc%2faAbB");
    }

    @Test
    public void testQueryStringRemove() throws Exception {
        doTestRewrite("RewriteRule ^/b/(.*) /c/$1?", "/b/d?id=1", "/c/d", null);
    }

    @Test
    public void testQueryStringRemoveInvalid() throws Exception {
        doTestRewrite("RewriteRule ^/b/(.*) /c/$1?", "/b/d?=1", "/c/d", null);
    }

    @Test
    public void testNonAsciiQueryString() throws Exception {
        doTestRewrite("RewriteRule ^/b/(.*) /c?$1",
                "/b/id=%E5%9C%A8%E7%BA%BF%E6%B5%8B%E8%AF%95",
                "/c", "id=%E5%9C%A8%E7%BA%BF%E6%B5%8B%E8%AF%95");
    }


    @Test
    public void testNonAsciiQueryStringAndPath() throws Exception {
        doTestRewrite("RewriteRule ^/b/(.*)/(.*) /c/$1?$2",
                "/b/%E5%9C%A8%E7%BA%BF/id=%E6%B5%8B%E8%AF%95",
                "/c/%E5%9C%A8%E7%BA%BF", "id=%E6%B5%8B%E8%AF%95");
    }


    @Test
    public void testNonAsciiQueryStringAndRedirect() throws Exception {
        doTestRewrite("RewriteRule ^/b/(.*) /c?$1 [R]",
                "/b/id=%E5%9C%A8%E7%BA%BF%E6%B5%8B%E8%AF%95",
                "/c", "id=%E5%9C%A8%E7%BA%BF%E6%B5%8B%E8%AF%95");
    }


    @Test
    public void testNonAsciiQueryStringAndPathAndRedirect() throws Exception {
        doTestRewrite("RewriteRule ^/b/(.*)/(.*) /c/$1?$2 [R]",
                "/b/%E5%9C%A8%E7%BA%BF/id=%E6%B5%8B%E8%AF%95",
                "/c/%E5%9C%A8%E7%BA%BF", "id=%E6%B5%8B%E8%AF%95");
    }


    @Test
    public void testNonAsciiQueryStringWithB() throws Exception {
        doTestRewrite("RewriteRule ^/b/(.*)/id=(.*) /c?filename=$1&id=$2 [B]",
                "/b/file01/id=%E5%9C%A8%E7%BA%BF%E6%B5%8B%E8%AF%95", "/c",
                "filename=file01&id=%E5%9C%A8%E7%BA%BF%E6%B5%8B%E8%AF%95");
    }


    @Test
    public void testNonAsciiQueryStringAndPathAndRedirectWithB() throws Exception {
        // Note the double encoding of the result (httpd produces the same result)
        doTestRewrite("RewriteRule ^/b/(.*)/(.*)/id=(.*) /c/$1?filename=$2&id=$3 [B,R]",
                "/b/%E5%9C%A8%E7%BA%BF/file01/id=%E6%B5%8B%E8%AF%95",
                "/c/%E5%9C%A8%E7%BA%BF",
                "filename=file01&id=%E6%B5%8B%E8%AF%95");
    }


    @Test
    public void testUtf8WithBothQsFlagsNone() throws Exception {
        // Note %C2%A1 == \u00A1
        doTestRewrite("RewriteRule ^/b/(.*)/(.*) /c/\u00A1$1?$2",
                "/b/%C2%A1/id=%C2%A1?di=%C2%AE", "/c/%C2%A1%C2%A1", "id=%C2%A1");
    }


    @Test
    public void testUtf8WithBothQsFlagsB() throws Exception {
        // Note %C2%A1 == \u00A1
        doTestRewrite("RewriteRule ^/b/(.*)/(.*) /c/\u00A1$1?$2 [B]",
                "/b/%C2%A1/id=%C2%A1?di=%C2%AE", "/c/%C2%A1%C2%A1", "id=%C2%A1");
    }


    @Test
    public void testUtf8WithBothQsFlagsR() throws Exception {
        // Note %C2%A1 == \u00A1
        doTestRewrite("RewriteRule ^/b/(.*)/(.*) /c/\u00A1$1?$2 [R]",
                "/b/%C2%A1/id=%C2%A1?di=%C2%AE", "/c/%C2%A1%C2%A1", "id=%C2%A1");
    }


    @Test
    public void testUtf8WithBothQsFlagsRB() throws Exception {
        // Note %C2%A1 == \u00A1
        doTestRewrite("RewriteRule ^/b/(.*)/(.*) /c/\u00A1$1?$2 [R,B]",
                "/b/%C2%A1/id=%C2%A1?di=%C2%AE", "/c/%C2%A1%C2%A1", "id=%C2%A1");
    }


    @Test
    public void testUtf8WithBothQsFlagsRNE() throws Exception {
        // Note %C2%A1 == \u00A1
        // Failing to escape the redirect means UTF-8 bytes in the Location
        // header which will be treated as if they are ISO-8859-1
        doTestRewrite("RewriteRule ^/b/(.*)/(.*) /c/\u00A1$1?$2 [R,NE]",
                "/b/%C2%A1/id=%C2%A1?di=%C2%AE", null);
    }


    @Test
    public void testUtf8WithBothQsFlagsRBNE() throws Exception {
        // Note %C2%A1 == \u00A1
        // Failing to escape the redirect means UTF-8 bytes in the Location
        // header which will be treated as if they are ISO-8859-1
        doTestRewrite("RewriteRule ^/b/(.*)/(.*) /c/\u00A1$1?$2 [R,B,NE]",
                "/b/%C2%A1/id=%C2%A1?di=%C2%AE", null);
    }


    @Test
    public void testUtf8WithBothQsFlagsBQSA() throws Exception {
        // Note %C2%A1 == \u00A1
        doTestRewrite("RewriteRule ^/b/(.*)/(.*) /c/\u00A1$1?$2 [B,QSA]",
                "/b/%C2%A1/id=%C2%A1?di=%C2%AE", "/c/%C2%A1%C2%A1",
                "id=%C2%A1&di=%C2%AE");
    }


    @Test
    public void testUtf8WithBothQsFlagsRQSA() throws Exception {
        // Note %C2%A1 == \u00A1
        doTestRewrite("RewriteRule ^/b/(.*)/(.*) /c/\u00A1$1?$2 [R,QSA]",
                "/b/%C2%A1/id=%C2%A1?di=%C2%AE", "/c/%C2%A1%C2%A1",
                "id=%C2%A1&di=%C2%AE");
    }


    @Test
    public void testUtf8WithBothQsFlagsRBQSA() throws Exception {
        // Note %C2%A1 == \u00A1
        doTestRewrite("RewriteRule ^/b/(.*)/(.*) /c/\u00A1$1?$2 [R,B,QSA]",
                "/b/%C2%A1/id=%C2%A1?di=%C2%AE", "/c/%C2%A1%C2%A1",
                "id=%C2%A1&di=%C2%AE");
    }


    @Test
    public void testUtf8WithBothQsFlagsRNEQSA() throws Exception {
        // Note %C2%A1 == \u00A1
        // Failing to escape the redirect means UTF-8 bytes in the Location
        // header which will be treated as if they are ISO-8859-1
        doTestRewrite("RewriteRule ^/b/(.*)/(.*) /c/\u00A1$1?$2 [R,NE,QSA]",
                "/b/%C2%A1/id=%C2%A1?di=%C2%AE", null);
    }


    @Test
    public void testUtf8WithBothQsFlagsRBNEQSA() throws Exception {
        // Note %C2%A1 == \u00A1
        // Failing to escape the redirect means UTF-8 bytes in the Location
        // header which will be treated as if they are ISO-8859-1
        doTestRewrite("RewriteRule ^/b/(.*)/(.*) /c/\u00A1$1?$2 [R,B,NE,QSA]",
                "/b/%C2%A1/id=%C2%A1?di=%C2%AE", null);
    }


    @Test
    public void testUtf8WithOriginalQsFlagsNone() throws Exception {
        // Note %C2%A1 == \u00A1
        doTestRewrite("RewriteRule ^/b/(.*) /c/\u00A1$1",
                "/b/%C2%A1?id=%C2%A1", "/c/%C2%A1%C2%A1", "id=%C2%A1");
    }


    @Test
    public void testUtf8WithOriginalQsFlagsB() throws Exception {
        // Note %C2%A1 == \u00A1
        doTestRewrite("RewriteRule ^/b/(.*) /c/\u00A1$1 [B]",
                "/b/%C2%A1?id=%C2%A1", "/c/%C2%A1%C2%A1", "id=%C2%A1");
    }


    @Test
    public void testUtf8WithOriginalQsFlagsR() throws Exception {
        // Note %C2%A1 == \u00A1
        doTestRewrite("RewriteRule ^/b/(.*) /c/\u00A1$1 [R]",
                "/b/%C2%A1?id=%C2%A1", "/c/%C2%A1%C2%A1", "id=%C2%A1");
    }


    @Test
    public void testUtf8WithOriginalQsFlagsRB() throws Exception {
        // Note %C2%A1 == \u00A1
        doTestRewrite("RewriteRule ^/b/(.*) /c/\u00A1$1 [R,B]",
                "/b/%C2%A1?id=%C2%A1", "/c/%C2%A1%C2%A1", "id=%C2%A1");
    }


    @Test
    public void testUtf8WithOriginalQsFlagsRNE() throws Exception {
        // Note %C2%A1 == \u00A1
        // Failing to escape the redirect means UTF-8 bytes in the Location
        // header which will be treated as if they are ISO-8859-1
        doTestRewrite("RewriteRule ^/b/(.*) /c/\u00A1$1 [R,NE]",
                "/b/%C2%A1?id=%C2%A1", null);
    }


    @Test
    public void testUtf8WithOriginalQsFlagsRBNE() throws Exception {
        // Note %C2%A1 == \u00A1
        // Failing to escape the redirect means UTF-8 bytes in the Location
        // header which will be treated as if they are ISO-8859-1
        doTestRewrite("RewriteRule ^/b/(.*) /c/\u00A1$1 [R,B,NE]",
                "/b/%C2%A1?id=%C2%A1", null);
    }


    @Test
    public void testUtf8WithRewriteQsFlagsNone() throws Exception {
        // Note %C2%A1 == \u00A1
        doTestRewrite("RewriteRule ^/b/(.*)/(.*) /c/\u00A1$1?$2",
                "/b/%C2%A1/id=%C2%A1", "/c/%C2%A1%C2%A1", "id=%C2%A1");
    }


    @Test
    public void testUtf8WithRewriteQsFlagsB() throws Exception {
        // Note %C2%A1 == \u00A1
        doTestRewrite("RewriteRule ^/b/(.*)/(.*) /c/\u00A1$1?$2 [B]",
                "/b/%C2%A1/id=%C2%A1", "/c/%C2%A1%C2%A1", "id=%C2%A1");
    }


    @Test
    public void testUtf8WithRewriteQsFlagsR() throws Exception {
        // Note %C2%A1 == \u00A1
        doTestRewrite("RewriteRule ^/b/(.*)/(.*) /c/\u00A1$1?$2 [R]",
                "/b/%C2%A1/id=%C2%A1", "/c/%C2%A1%C2%A1", "id=%C2%A1");
    }


    @Test
    public void testUtf8WithBothQsFlagsQSA() throws Exception {
        // Note %C2%A1 == \u00A1
        doTestRewrite("RewriteRule ^/b/(.*)/(.*) /c/\u00A1$1?$2 [QSA]",
                "/b/%C2%A1/id=%C2%A1?di=%C2%AE", "/c/%C2%A1%C2%A1",
                "id=%C2%A1&di=%C2%AE");
    }


    @Test
    public void testUtf8WithRewriteQsFlagsRB() throws Exception {
        // Note %C2%A1 == \u00A1
        doTestRewrite("RewriteRule ^/b/(.*)/(.*) /c/\u00A1$1?$2 [R,B]",
                "/b/%C2%A1/id=%C2%A1", "/c/%C2%A1%C2%A1", "id=%C2%A1");
    }


    @Test
    public void testUtf8WithRewriteQsFlagsRNE() throws Exception {
        // Note %C2%A1 == \u00A1
        // Failing to escape the redirect means UTF-8 bytes in the Location
        // header which will be treated as if they are ISO-8859-1
        doTestRewrite("RewriteRule ^/b/(.*)/(.*) /c/\u00A1$1?$2 [R,NE]",
                "/b/%C2%A1/id=%C2%A1", null);
    }


    @Test
    public void testUtf8WithRewriteQsFlagsRBNE() throws Exception {
        // Note %C2%A1 == \u00A1
        // Failing to escape the redirect means UTF-8 bytes in the Location
        // header which will be treated as if they are ISO-8859-1
        doTestRewrite("RewriteRule ^/b/(.*)/(.*) /c/\u00A1$1?$2 [R,B,NE]",
                "/b/%C2%A1/id=%C2%A1", null);
    }


    @Test
    public void testUtf8WithRewriteQsFlagsQSA() throws Exception {
        // Note %C2%A1 == \u00A1
        doTestRewrite("RewriteRule ^/b/(.*)/(.*) /c/\u00A1$1?$2 [QSA]",
                "/b/%C2%A1/id=%C2%A1", "/c/%C2%A1%C2%A1",
                "id=%C2%A1");
    }


    @Test
    public void testUtf8FlagsNone() throws Exception {
        // Note %C2%A1 == \u00A1
        doTestRewrite("RewriteRule ^/b/(.*) /c/\u00A1$1", "/b/%C2%A1", "/c/%C2%A1%C2%A1");
    }


    @Test
    public void testUtf8FlagsB() throws Exception {
        // Note %C2%A1 == \u00A1
        doTestRewrite("RewriteRule ^/b/(.*) /c/\u00A1$1 [B]", "/b/%C2%A1", "/c/%C2%A1%C2%A1");
    }


    @Test
    public void testUtf8FlagsR() throws Exception {
        // Note %C2%A1 == \u00A1
        doTestRewrite("RewriteRule ^/b/(.*) /c/\u00A1$1 [R]", "/b/%C2%A1", "/c/%C2%A1%C2%A1");
    }


    @Test
    public void testUtf8FlagsRB() throws Exception {
        // Note %C2%A1 == \u00A1
        doTestRewrite("RewriteRule ^/b/(.*) /c/\u00A1$1 [R,B]", "/b/%C2%A1", "/c/%C2%A1%C2%A1");
    }


    @Test
    public void testUtf8FlagsRNE() throws Exception {
        // Note %C2%A1 == \u00A1
        // Failing to escape the redirect means UTF-8 bytes in the Location
        // header which will be treated as if they are ISO-8859-1
        doTestRewrite("RewriteRule ^/b/(.*) /c/\u00A1$1 [R,NE]", "/b/%C2%A1", null);
    }


    @Test
    public void testUtf8FlagsRBNE() throws Exception {
        // Note %C2%A1 == \u00A1
        // Failing to escape the redirect means UTF-8 bytes in the Location
        // header which will be treated as if they are ISO-8859-1
        doTestRewrite("RewriteRule ^/b/(.*) /c/\u00A1$1 [R,B,NE]", "/b/%C2%A1", null);
    }


    @Test
    public void testFlagsNC() throws Exception {
        // https://bz.apache.org/bugzilla/show_bug.cgi?id=60116
        doTestRewrite("RewriteCond %{QUERY_STRING} a=([a-z]*) [NC]\n"
                + "RewriteRule .* - [E=X-Test:%1]",
                    "/c?a=aAa", "/c", "a=aAa", "aAa");
    }


    @Test
    public void testHostRewrite() throws Exception {
        // Based on report from users list that ':' was encoded and breaking
        // the redirect
        doTestRewrite("RewriteRule ^/b(.*) http://%{HTTP_HOST}:%{SERVER_PORT}/a$1 [R]",
                "/b/%255A", "/a/%255A");
    }


    @Test
    public void testDefaultRedirect() throws Exception {
         // Disable the following of redirects for this test only
        boolean originalValue = HttpURLConnection.getFollowRedirects();
        HttpURLConnection.setFollowRedirects(false);
        try {
            doTestRedirect("RewriteRule ^/from/a$ /to/b [R]", "/redirect/from/a", "/redirect/to/b",
                302);
        } finally {
            HttpURLConnection.setFollowRedirects(originalValue);
        }
    }


    @Test
    public void testTempRedirect() throws Exception {
         // Disable the following of redirects for this test only
        boolean originalValue = HttpURLConnection.getFollowRedirects();
        HttpURLConnection.setFollowRedirects(false);
        try {
            doTestRedirect("RewriteRule ^/from/a$ /to/b [R=temp]", "/redirect/from/a", "/redirect/to/b",
                302);
        } finally {
            HttpURLConnection.setFollowRedirects(originalValue);
        }
    }


    @Test
    public void testPermanentRedirect() throws Exception {
         // Disable the following of redirects for this test only
        boolean originalValue = HttpURLConnection.getFollowRedirects();
        HttpURLConnection.setFollowRedirects(false);
        try {
            doTestRedirect("RewriteRule ^/from/a$ /to/b [R=permanent]", "/redirect/from/a", "/redirect/to/b",
                301);
        } finally {
            HttpURLConnection.setFollowRedirects(originalValue);
        }
    }


    @Test
    public void testSeeotherRedirect() throws Exception {
         // Disable the following of redirects for this test only
        boolean originalValue = HttpURLConnection.getFollowRedirects();
        HttpURLConnection.setFollowRedirects(false);
        try {
            doTestRedirect("RewriteRule ^/from/a$ /to/b [R=seeother]", "/redirect/from/a", "/redirect/to/b",
                303);
        } finally {
            HttpURLConnection.setFollowRedirects(originalValue);
        }
    }


    @Test
    public void test307Redirect() throws Exception {
         // Disable the following of redirects for this test only
        boolean originalValue = HttpURLConnection.getFollowRedirects();
        HttpURLConnection.setFollowRedirects(false);
        try {
            doTestRedirect("RewriteRule ^/from/a$ /to/b [R=307]", "/redirect/from/a", "/redirect/to/b",
                307);
        } finally {
            HttpURLConnection.setFollowRedirects(originalValue);
        }
    }


    @Test
    public void testBackReferenceRewrite() throws Exception {
        doTestRewrite("RewriteRule ^/b/(rest)?$ /c/$1", "/b/rest", "/c/rest");
    }


    @Test
    public void testEmptyBackReferenceRewrite() throws Exception {
        doTestRewrite("RewriteRule ^/b/(rest)?$ /c/$1", "/b/", "/c/");
    }


    private void doTestRewrite(String config, String request, String expectedURI) throws Exception {
        doTestRewrite(config, request, expectedURI, null);
    }


    private void doTestRewrite(String config, String request, String expectedURI,
            String expectedQueryString) throws Exception {
        doTestRewrite(config, request, expectedURI, expectedQueryString, null);
    }


    private void doTestRewrite(String config, String request, String expectedURI,
            String expectedQueryString, String expectedAttributeValue) throws Exception {

        Tomcat tomcat = getTomcatInstance();

        // No file system docBase required
        Context ctx = tomcat.addContext("", null);

        RewriteValve rewriteValve = new RewriteValve();
        ctx.getPipeline().addValve(rewriteValve);

        rewriteValve.setConfiguration(config);

        Tomcat.addServlet(ctx, "snoop", new SnoopServlet());
        ctx.addServletMappingDecoded("/a/Z", "snoop");
        ctx.addServletMappingDecoded("/a/%5A", "snoop");
        ctx.addServletMappingDecoded("/c/*", "snoop");
        ctx.addServletMappingDecoded("/W/*", "snoop");
        Tomcat.addServlet(ctx, "default", new DefaultServlet());
        ctx.addServletMappingDecoded("/", "default");

        tomcat.start();

        ByteChunk res = new ByteChunk();
        int rc = getUrl("http://localhost:" + getPort() + request, res, null);
        res.setCharset(StandardCharsets.UTF_8);

        if (expectedURI == null) {
            // Rewrite is expected to fail. Probably because invalid characters
            // were written into the request target
            Assert.assertEquals(400, rc);
        } else {
            // If there is an expected URI, the request should be successful
            Assert.assertEquals(200, rc);
            String body = res.toString();
            RequestDescriptor requestDesc = SnoopResult.parse(body);
            String requestURI = requestDesc.getRequestInfo("REQUEST-URI");
            Assert.assertEquals(expectedURI, requestURI);

            if (expectedQueryString == null) {
                Assert.assertTrue(requestDesc.getParams().isEmpty());
            } else {
                String queryString = requestDesc.getRequestInfo("REQUEST-QUERY-STRING");
                Assert.assertEquals(expectedQueryString, queryString);
            }

            if (expectedAttributeValue != null) {
                String attributeValue = requestDesc.getAttribute("X-Test");
                Assert.assertEquals(expectedAttributeValue, attributeValue);
            }
        }
    }

    private void doTestRedirect(String config, String request, String expectedURI,
        int expectedStatusCode) throws Exception {

        Tomcat tomcat = getTomcatInstance();

        // No file system docBase required
        Context ctx = tomcat.addContext("redirect", null);

        RewriteValve rewriteValve = new RewriteValve();
        ctx.getPipeline().addValve(rewriteValve);

        rewriteValve.setConfiguration(config);

        Tomcat.addServlet(ctx, "tester", new TesterServlet());
        ctx.addServletMappingDecoded("/from/a", "tester");
        ctx.addServletMappingDecoded("/to/b", "tester");

        tomcat.start();

        ByteChunk res = new ByteChunk();
        Map<String, List<String>> resHead = new HashMap<>();
        int rc = getUrl("http://localhost:" + getPort() + request, res, null, resHead);
        res.setCharset(StandardCharsets.UTF_8);

        if (expectedURI == null) {
            // Rewrite is expected to fail. Probably because invalid characters
            // were written into the request target
            Assert.assertEquals(400, rc);
        } else {
            List<String> locations = resHead.get("Location");
            Assert.assertFalse(locations.isEmpty());
            String redirectURI = locations.get(0);
            Assert.assertEquals(expectedURI, redirectURI);
            Assert.assertEquals(expectedStatusCode, rc);
        }
    }


    @Test
    public void testEncodedUriSimple() throws Exception {
        doTestRewriteWithEncoding("aaa");
    }


    @Test
    public void testEncodedUriEncodedQuestionMark01() throws Exception {
        doTestRewriteWithEncoding("a%3fa");
    }


    @Test
    public void testEncodedUriEncodedQuestionMark02() throws Exception {
        doTestRewriteWithEncoding("%3faa");
    }


    @Test
    public void testEncodedUriEncodedQuestionMark03() throws Exception {
        doTestRewriteWithEncoding("aa%3f");
    }


    @Test
    public void testEncodedUriEncodedQuestionMarkAndQueryString() throws Exception {
        doTestRewriteWithEncoding("a%3fa?b=c", "a%3fa", "b=c");
    }


    @Test
    public void testEncodedUriEncodedSemicolon01() throws Exception {
        doTestRewriteWithEncoding("a%3ba");
    }


    @Test
    public void testEncodedUriEncodedSemicolon02() throws Exception {
        doTestRewriteWithEncoding("%3baa");
    }


    @Test
    public void testEncodedUriEncodedSemicolon03() throws Exception {
        doTestRewriteWithEncoding("aa%3b");
    }


    private void doTestRewriteWithEncoding(String segment) throws Exception {
        doTestRewriteWithEncoding(segment, segment, null);
    }

    private void doTestRewriteWithEncoding(String segment, String expectedSegment, String expectedQueryString)
            throws Exception {
        Tomcat tomcat = getTomcatInstance();

        // No file system docBase required
        Context ctx = tomcat.addContext("", null);

        RewriteValve rewriteValve = new RewriteValve();
        tomcat.getHost().getPipeline().addValve(rewriteValve);

        rewriteValve.setConfiguration("RewriteRule ^/source/(.*)$ /target/$1");

        Tomcat.addServlet(ctx, "snoop", new SnoopServlet());
        ctx.addServletMappingDecoded("/target/*", "snoop");

        tomcat.start();

        ByteChunk res = new ByteChunk();
        int rc = getUrl("http://localhost:" + getPort() + "/source/" + segment, res, null);

        Assert.assertEquals(HttpServletResponse.SC_OK, rc);

        res.setCharset(StandardCharsets.UTF_8);
        String body = res.toString();
        Assert.assertTrue(body, body.contains("REQUEST-URI: /target/" + expectedSegment));
        Assert.assertTrue(body, body.contains("PATH-INFO: /" +
                URLDecoder.decode(expectedSegment, "UTF-8")));
        Assert.assertTrue(body, body.contains("REQUEST-QUERY-STRING: " + expectedQueryString));
    }


    @Test
    public void testEncodedQuestionMarkDoesNotBypassForbiddenRule() throws Exception {
        doTestRewriteForbiddenBypass("secret%3fx");
    }


    @Test
    public void testEncodedSemicolonDoesNotBypassForbiddenRule() throws Exception {
        doTestRewriteForbiddenBypass("secret%3bx");
    }


    private void doTestRewriteForbiddenBypass(String segment) throws Exception {
        Tomcat tomcat = getTomcatInstance();

        // No file system docBase required
        Context ctx = tomcat.addContext("", null);

        RewriteValve rewriteValve = new RewriteValve();
        tomcat.getHost().getPipeline().addValve(rewriteValve);

        // The second rule blocks access to the protected resource
        rewriteValve.setConfiguration("RewriteRule ^/source/(.*)$ /target/$1\n" +
                "RewriteRule ^/target/secret$ - [F]");

        Tomcat.addServlet(ctx, "snoop", new SnoopServlet());
        ctx.addServletMappingDecoded("/target/secret", "snoop");

        tomcat.start();

        // Direct access to the protected resource is blocked by the rules
        ByteChunk res = new ByteChunk();
        int rc = getUrl("http://localhost:" + getPort() + "/source/secret", res, null);
        Assert.assertEquals(HttpServletResponse.SC_FORBIDDEN, rc);

        // An encoded '?' or ';' must not be re-interpreted after the rules have
        // been applied and so must not provide access to the protected resource
        res.recycle();
        rc = getUrl("http://localhost:" + getPort() + "/source/" + segment, res, null);
        Assert.assertEquals(HttpServletResponse.SC_NOT_FOUND, rc);
        res.setCharset(StandardCharsets.UTF_8);
        String body = res.toString();
        Assert.assertFalse(body, body.contains("REQUEST-URI: /target/secret"));
    }


    private static final String TRAVERSAL_SECRET = "rewrite-traversal-secret";


    @Test
    public void testQueryStringEncodedTraversalWebInf() throws Exception {
        doTestRewriteTraversalProtectedGet("WEB-INF");
    }


    @Test
    public void testQueryStringEncodedTraversalMetaInf() throws Exception {
        doTestRewriteTraversalProtectedGet("META-INF");
    }


    @Test
    public void testQueryStringEncodedTraversalPutWebInf() throws Exception {
        File docBase = startTraversalTest();

        // A rewritten path that remains within the web application may be written
        int rc = putUrl("http://localhost:" + getPort() + "/b?a=%2e%2e%2fupload.txt", "upload");
        Assert.assertEquals(HttpServletResponse.SC_CREATED, rc);
        Assert.assertTrue(new File(docBase, "upload.txt").isFile());

        // An encoded "../" in the rewritten path must not allow content to be written to WEB-INF
        rc = putUrl("http://localhost:" + getPort() + "/b?a=%2e%2e%2fWEB-INF%2fevil.txt", "evil");
        Assert.assertEquals(HttpServletResponse.SC_NOT_FOUND, rc);
        Assert.assertFalse(new File(docBase, "WEB-INF/evil.txt").exists());
    }


    /*
     * A re-write rule that copies the (still %nn encoded) query string into the path must not allow encoded "../"
     * sequences to bypass the protection for /WEB-INF/ and /META-INF/. The rewritten path has to be decoded before it
     * is normalized.
     */
    private void doTestRewriteTraversalProtectedGet(String protectedDir) throws Exception {
        startTraversalTest();

        // A rewritten path that remains within the web application is served
        ByteChunk res = new ByteChunk();
        int rc = getUrl("http://localhost:" + getPort() + "/b?a=%2e%2e%2fpublic.txt", res, null);
        Assert.assertEquals(HttpServletResponse.SC_OK, rc);
        res.setCharset(StandardCharsets.UTF_8);
        Assert.assertEquals("public", res.toString());

        // An encoded "../" in the rewritten path must not provide access to protected resources
        res = new ByteChunk();
        rc = getUrl("http://localhost:" + getPort() + "/b?a=%2e%2e%2f" + protectedDir + "%2fsecret.txt", res, null);
        Assert.assertEquals(HttpServletResponse.SC_NOT_FOUND, rc);
        res.setCharset(StandardCharsets.UTF_8);
        String body = res.toString();
        Assert.assertFalse(body, body.contains(TRAVERSAL_SECRET));
    }


    private File startTraversalTest() throws Exception {
        File docBase = Files.createTempDirectory(getTemporaryDirectory().toPath(), "rewrite").toFile();
        addDeleteOnTearDown(docBase);
        writeFile(new File(docBase, "public.txt"), "public");
        writeFile(new File(docBase, "WEB-INF/secret.txt"), TRAVERSAL_SECRET);
        writeFile(new File(docBase, "META-INF/secret.txt"), TRAVERSAL_SECRET);

        Tomcat tomcat = getTomcatInstance();
        Context ctx = tomcat.addContext("", docBase.getAbsolutePath());

        RewriteValve rewriteValve = new RewriteValve();
        ctx.getPipeline().addValve(rewriteValve);

        rewriteValve.setConfiguration("RewriteCond %{QUERY_STRING} a=(.*)\nRewriteRule ^/b.*$ /z/%1");

        Wrapper w = Tomcat.addServlet(ctx, "default", DefaultServlet.class.getName());
        w.addInitParameter("readonly", "false");
        ctx.addServletMappingDecoded("/", "default");

        tomcat.start();

        return docBase;
    }


    private static void writeFile(File file, String content) throws IOException {
        File parent = file.getParentFile();
        Assert.assertTrue(parent.isDirectory() || parent.mkdirs());
        Files.write(file.toPath(), content.getBytes(StandardCharsets.UTF_8));
    }


    private static int putUrl(String path, String body) throws IOException {
        HttpURLConnection connection = (HttpURLConnection) new URL(path).openConnection();
        try {
            connection.setDoOutput(true);
            connection.setRequestMethod("PUT");
            try (OutputStream os = connection.getOutputStream()) {
                os.write(body.getBytes(StandardCharsets.UTF_8));
            }
            return connection.getResponseCode();
        } finally {
            connection.disconnect();
        }
    }


    @Test
    public void testOrCondDoesNotSkipNonOrCond() throws Exception {
        doTestOrCond("/other", HttpServletResponse.SC_OK);
    }


    @Test
    public void testOrCondAppliesNonOrCond() throws Exception {
        doTestOrCond("/admin", HttpServletResponse.SC_FOUND);
    }


    private void doTestOrCond(String request, int expectedStatus) throws Exception {
        Tomcat tomcat = getTomcatInstance();

        // No file system docBase required
        Context ctx = tomcat.addContext("", null);

        RewriteValve rewriteValve = new RewriteValve();
        ctx.getPipeline().addValve(rewriteValve);

        rewriteValve.setConfiguration(
                "RewriteCond %{HTTP_HOST} localhost [OR]\n" +
                        "RewriteCond %{HTTP_HOST} 127.0.0.1\n" +
                        "RewriteCond %{REQUEST_URI} ^/admin\n" +
                "RewriteRule ^(.*) /blocked$1 [R]");

        Tomcat.addServlet(ctx, "snoop", new SnoopServlet());
        ctx.addServletMappingDecoded("/other", "snoop");
        ctx.addServletMappingDecoded("/admin", "snoop");

        tomcat.start();

        // Do not follow redirects so the [R] response can be observed
        URL url = new URL("http://localhost:" + getPort() + request);
        HttpURLConnection connection = (HttpURLConnection) url.openConnection();
        connection.setInstanceFollowRedirects(false);
        try {
            int rc = connection.getResponseCode();
            Assert.assertEquals(expectedStatus, rc);

            if (expectedStatus == HttpServletResponse.SC_OK) {
                ByteChunk res = new ByteChunk();
                byte[] buf = new byte[2048];
                int rd;
                try (java.io.InputStream is = connection.getInputStream()) {
                    while ((rd = is.read(buf)) > 0) {
                        res.append(buf, 0, rd);
                    }
                }
                res.setCharset(StandardCharsets.UTF_8);
                String body = res.toString();
                Assert.assertTrue(body, body.contains("REQUEST-URI: " + request));
            }
        } finally {
            connection.disconnect();
        }
    }
}

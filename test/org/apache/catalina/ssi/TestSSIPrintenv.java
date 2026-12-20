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
package org.apache.catalina.ssi;

import java.io.IOException;
import java.io.PrintWriter;
import java.io.StringWriter;
import java.util.Collection;
import java.util.Date;
import java.util.HashMap;
import java.util.Map;

import org.junit.Assert;
import org.junit.Test;

/**
 * Tests for the SSI <code>printenv</code> command. The output of the command
 * must be encoded so that user provided data (such as the query string) can
 * not be used to inject markup into the generated page (CVE-2019-0221).
 */
public class TestSSIPrintenv {

    private static final long LAST_MODIFIED = 60 * 60 * 24 * 1000;

    private static final String XSS = "<script>alert('xss')</script>";


    @Test
    public void testValueIsEncoded() throws Exception {
        TesterSSIExternalResolver r = new TesterSSIExternalResolver();
        r.setVariableValue("QUERY_STRING_UNESCAPED", XSS);
        r.setVariableValue("HTTP_USER_AGENT", "a\"b&c");

        String output = doPrintenv(r);

        Assert.assertFalse(output, output.contains("<script>"));
        Assert.assertFalse(output, output.contains("</script>"));
        Assert.assertTrue(output, output.contains("QUERY_STRING_UNESCAPED=" +
                "&lt;script&gt;alert('xss')&lt;/script&gt;\n"));
        Assert.assertTrue(output, output.contains(
                "HTTP_USER_AGENT=a&quot;b&amp;c\n"));
    }


    @Test
    public void testPlainValueUnchanged() throws Exception {
        TesterSSIExternalResolver r = new TesterSSIExternalResolver();
        r.setVariableValue("QUERY_STRING", "a=b");

        String output = doPrintenv(r);

        Assert.assertTrue(output, output.contains("QUERY_STRING=a=b\n"));
    }


    @Test
    public void testArgumentsProduceError() throws Exception {
        TesterSSIExternalResolver r = new TesterSSIExternalResolver();
        r.setVariableValue("QUERY_STRING_UNESCAPED", XSS);
        SSIMediator mediator = new SSIMediator(r, LAST_MODIFIED);

        StringWriter sw = new StringWriter();
        PrintWriter pw = new PrintWriter(sw);
        long lastModified = new SSIPrintenv().process(mediator, "printenv",
                new String[] { "var" }, new String[] { "x" }, pw);
        pw.flush();

        Assert.assertEquals(0, lastModified);
        Assert.assertEquals(mediator.getConfigErrMsg(), sw.toString());
    }


    private static String doPrintenv(SSIExternalResolver r) {
        SSIMediator mediator = new SSIMediator(r, LAST_MODIFIED);

        StringWriter sw = new StringWriter();
        PrintWriter pw = new PrintWriter(sw);
        new SSIPrintenv().process(mediator, "printenv", new String[0],
                new String[0], pw);
        pw.flush();
        return sw.toString();
    }


    private static class TesterSSIExternalResolver
            implements SSIExternalResolver {

        private Map<String,String> variables = new HashMap<>();

        @Override
        public void addVariableNames(Collection<String> variableNames) {
            for (String name : variables.keySet()) {
                variableNames.add(name);
            }
        }

        @Override
        public String getVariableValue(String name) {
            return variables.get(name);
        }

        @Override
        public void setVariableValue(String name, String value) {
            if (value == null) {
                variables.remove(name);
            } else {
                variables.put(name, value);
            }
        }

        @Override
        public Date getCurrentDate() {
            return new Date();
        }

        @Override
        public long getFileSize(String path, boolean virtual)
                throws IOException {
            return 0;
        }

        @Override
        public long getFileLastModified(String path, boolean virtual)
                throws IOException {
            return 0;
        }

        @Override
        public String getFileText(String path, boolean virtual)
                throws IOException {
            return null;
        }

        @Override
        public void log(String message, Throwable throwable) {
            // NO-OP
        }
    }
}

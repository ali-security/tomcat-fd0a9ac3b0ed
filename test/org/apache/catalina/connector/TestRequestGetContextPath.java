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
package org.apache.catalina.connector;

import javax.servlet.ServletContext;

import org.junit.Assert;
import org.junit.Test;

import org.easymock.EasyMock;

/*
 * Unit tests for the derivation of the (encoded) context path from the request
 * URI in Request.getContextPath(). This is the 8.5.x location of the logic
 * that later versions moved to RequestUtil.getContextPathEncoded().
 */
public class TestRequestGetContextPath {

    @Test
    public void testGetContextPathEncodedRoot() {
        doTestGetContextPathEncoded("", "/foo/bar", "");
    }


    @Test
    public void testGetContextPathEncodedSimple() {
        doTestGetContextPathEncoded("/examples", "/examples/async/async0", "/examples");
    }


    @Test
    public void testGetContextPathEncodedNoServletPath() {
        doTestGetContextPathEncoded("/examples", "/examples", "/examples");
    }


    @Test
    public void testGetContextPathEncodedMultiSegment() {
        doTestGetContextPathEncoded("/a/b", "/a/b/c/d", "/a/b");
    }


    @Test
    public void testGetContextPathEncodedPathParameters() {
        doTestGetContextPathEncoded("/examples", "/examples;a=b/async/async0", "/examples;a=b");
    }


    @Test
    public void testGetContextPathEncodedEncoded() {
        doTestGetContextPathEncoded("/ex amples", "/ex%20amples/async/async0", "/ex%20amples");
    }


    @Test
    public void testGetContextPathEncodedMultipleSlashes() {
        doTestGetContextPathEncoded("/examples", "/examples//async/async0", "/examples");
    }


    /*
     * The context path is reached via a path that is normalized by the container.
     */
    @Test
    public void testGetContextPathEncodedLeadingDotSegments() {
        doTestGetContextPathEncoded("/examples", "/a/b/../../examples/async/async0", "/a/b/../../examples");
    }


    /*
     * The first candidate that matches is followed by '..' so the context path must be longer. If it isn't, the
     * remainder of the URI is not within the context.
     */
    @Test
    public void testGetContextPathEncodedDotSegmentsAfterContext() {
        doTestGetContextPathEncoded("/examples", "/examples/../examples/async/async0", "/examples/../examples");
    }


    @Test
    public void testGetContextPathEncodedDotSegmentsAfterContextRepeated() {
        doTestGetContextPathEncoded("/examples", "/examples/../examples/../examples/async/async0",
                "/examples/../examples/../examples");
    }


    @Test
    public void testGetContextPathEncodedEncodedDotSegmentsAfterContext() {
        doTestGetContextPathEncoded("/examples", "/examples/%2e%2e/examples/async/async0",
                "/examples/%2e%2e/examples");
        doTestGetContextPathEncoded("/examples", "/examples/.%2E/examples/async/async0", "/examples/.%2E/examples");
    }


    @Test
    public void testGetContextPathEncodedDotSegmentsWithPathParameterAfterContext() {
        doTestGetContextPathEncoded("/examples", "/examples/..;x=y/examples/async/async0",
                "/examples/..;x=y/examples");
    }


    @Test
    public void testGetContextPathEncodedMultiSegmentDotSegmentsAfterContext() {
        doTestGetContextPathEncoded("/a/b", "/a/b/../b/c/d", "/a/b/../b");
    }


    /*
     * The dot segments that climb out of the context do not immediately follow the first match for the context path.
     */
    @Test
    public void testGetContextPathEncodedDotSegmentsLaterClimbOutOfContext() {
        doTestGetContextPathEncoded("/examples", "/examples/a/../../examples/async/async0",
                "/examples/a/../../examples");
        doTestGetContextPathEncoded("/examples", "/examples/a/b/c/../../../../examples/async/async0",
                "/examples/a/b/c/../../../../examples");
        doTestGetContextPathEncoded("/examples", "/examples/a/b/c/../../../../examples/a/../b",
                "/examples/a/b/c/../../../../examples");
    }


    /*
     * Enough dot segments to reach the context path but not to climb out of the context.
     */
    @Test
    public void testGetContextPathEncodedDotSegmentsReturnToContext() {
        doTestGetContextPathEncoded("/examples", "/examples/a/b/c/../../..", "/examples");
        doTestGetContextPathEncoded("/examples", "/examples/a/b/c/../../../d", "/examples");
    }


    /*
     * Dot segments that are within the servlet path / path info (do not climb out of the context) are not part of the
     * context path.
     */
    @Test
    public void testGetContextPathEncodedDotSegmentsWithinContext() {
        doTestGetContextPathEncoded("/examples", "/examples/foo/../bar", "/examples");
        doTestGetContextPathEncoded("/examples", "/examples/./bar", "/examples");
    }


    /*
     * If there is no longer candidate that matches, the first match is used rather than failing.
     */
    @Test
    public void testGetContextPathEncodedDotSegmentsNoLongerMatch() {
        doTestGetContextPathEncoded("/examples", "/examples/../x", "/examples");
        doTestGetContextPathEncoded("/examples", "/examples/..", "/examples");
        // More dot segments than there are segments (the request would be rejected before this point)
        doTestGetContextPathEncoded("/examples", "/examples/a/b/c/../../../../..", "/examples");
    }


    /*
     * Path parameters are removed before the URI is decoded so an encoded solidus within a path parameter is not a
     * separator.
     */
    @Test
    public void testGetContextPathEncodedEncodedSeparatorInPathParameter() {
        doTestGetContextPathEncoded("/test", "/test;v=%5cignored/target", "/test;v=%5cignored");
        doTestGetContextPathEncoded("/test", "/test;v=%2fignored/target", "/test;v=%2fignored");
        doTestGetContextPathEncoded("/test", "/test;a=%2f;b=%5c/target", "/test;a=%2f;b=%5c");
        doTestGetContextPathEncoded("/a/b", "/a;x=%2f/b;y=%5c/c", "/a;x=%2f/b;y=%5c");
    }


    @Test
    public void testGetContextPathEncodedPathParameterToEndOfUri() {
        doTestGetContextPathEncoded("/test", "/test;v=%2f", "/test;v=%2f");
    }


    @Test
    public void testGetContextPathEncodedEncodedSeparatorsNotDecoded() {
        // Neither is a separator as the connector does not decode them by default
        doTestGetContextPathEncoded("/test", "/test/x%2fy%5cz", "/test");
    }


    private static void doTestGetContextPathEncoded(String canonicalContextPath, final String requestUri,
            String expected) {
        final ServletContext servletContext = EasyMock.createMock(ServletContext.class);
        EasyMock.expect(servletContext.getContextPath()).andStubReturn(canonicalContextPath);
        EasyMock.replay(servletContext);

        Request request = new Request() {
            @Override
            public ServletContext getServletContext() {
                return servletContext;
            }

            @Override
            public String getRequestURI() {
                return requestUri;
            }
        };
        request.setConnector(new Connector());

        int slashCount = 0;
        for (int i = 0; i < canonicalContextPath.length(); i++) {
            if (canonicalContextPath.charAt(i) == '/') {
                slashCount++;
            }
        }
        request.getMappingData().contextSlashCount = slashCount;

        Assert.assertEquals(requestUri, expected, request.getContextPath());
    }
}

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

import org.junit.Assert;
import org.junit.Test;

import org.apache.catalina.Session;
import org.apache.catalina.session.StandardSession;

/**
 * The URL that the FORM authenticator redirects to after a successful login
 * must never be a protocol relative URL (i.e. a redirect to a different host).
 */
public class TestFormAuthenticatorSavedRequestURL {

    @Test
    public void testPlain() {
        doTest("/app/page", null, "/app/page");
    }

    @Test
    public void testQueryString() {
        doTest("/app/page", "a=b", "/app/page?a=b");
    }

    @Test
    public void testLeadingSlashes() {
        doTest("//evil.example.com/page", null, "/evil.example.com/page");
    }

    @Test
    public void testLeadingSlashBackslash() {
        doTest("/\\evil.example.com/page", null, "/evil.example.com/page");
    }

    @Test
    public void testLeadingBackslashes() {
        doTest("\\\\evil.example.com/page", "a=b", "/evil.example.com/page?a=b");
    }

    @Test
    public void testMixedLeadingSlashes() {
        doTest("//\\//\\evil.example.com/", null, "/evil.example.com/");
    }


    private void doTest(String requestURI, String queryString, String expected) {
        SavedRequest saved = new SavedRequest();
        saved.setRequestURI(requestURI);
        saved.setQueryString(queryString);

        Session session = new StandardSession(null);
        session.setNote(Constants.FORM_REQUEST_NOTE, saved);

        String url = new FormAuthenticator().savedRequestURL(session);

        Assert.assertEquals(expected, url);
        Assert.assertFalse(url, url.length() > 1 &&
                (url.charAt(1) == '/' || url.charAt(1) == '\\'));
    }
}

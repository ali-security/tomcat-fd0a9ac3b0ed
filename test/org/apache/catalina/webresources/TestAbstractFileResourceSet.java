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
package org.apache.catalina.webresources;

import java.io.File;
import java.io.FileOutputStream;
import java.io.OutputStream;
import java.lang.reflect.Method;
import java.nio.charset.StandardCharsets;
import java.nio.file.Files;
import java.nio.file.Path;
import java.nio.file.attribute.FileAttribute;
import java.util.logging.Level;
import java.util.logging.Logger;

import org.junit.Assert;
import org.junit.Assume;
import org.junit.Test;

import org.apache.catalina.WebResource;
import org.apache.catalina.WebResourceRoot;
import org.apache.catalina.startup.ExpandWar;
import org.apache.tomcat.unittest.TesterLogValidationFilter;
import org.apache.tomcat.util.compat.JrePlatform;

public class TestAbstractFileResourceSet {

    /*
     * ':' is not permitted in Windows file names. A file name that includes
     * ':' may refer to an NTFS alternate data stream (e.g. "index.jsp::$DATA")
     * and File#getCanonicalPath() does not behave consistently for such names
     * (particularly for network locations) so they must be rejected.
     */
    @Test
    public void testInvalidWindowsFilenameColon() throws Exception {
        doTestInvalidWindowsFilename("/index.jsp::$DATA", true);
        doTestInvalidWindowsFilename("/WEB-INF/web.xml::$DATA", true);
        doTestInvalidWindowsFilename("/index.jsp:", true);
        doTestInvalidWindowsFilename("/foo:bar.txt", true);
    }


    @Test
    public void testInvalidWindowsFilenameOther() throws Exception {
        doTestInvalidWindowsFilename("/index.jsp\"", true);
        doTestInvalidWindowsFilename("/index.jsp<", true);
        doTestInvalidWindowsFilename("/index.jsp>", true);
        doTestInvalidWindowsFilename("/index.jsp ", true);
    }


    @Test
    public void testValidWindowsFilename() throws Exception {
        doTestInvalidWindowsFilename("", false);
        doTestInvalidWindowsFilename("/index.jsp", false);
        doTestInvalidWindowsFilename("/WEB-INF/web.xml", false);
        doTestInvalidWindowsFilename("/foo bar.txt", false);
    }


    /*
     * End to end test of the request for the default NTFS data stream of a JSP
     * file. The source of the JSP must not be returned. Only relevant on
     * Windows.
     */
    @Test
    public void testAlternateDataStreamNotServed() throws Exception {
        Assume.assumeTrue(JrePlatform.IS_WINDOWS);

        Path tempDir = Files.createTempDirectory("test", new FileAttribute[0]);
        try {
            File jsp = new File(tempDir.toFile(), "index.jsp");
            try (OutputStream os = new FileOutputStream(jsp)) {
                os.write("<%= \"secret\" %>".getBytes(StandardCharsets.ISO_8859_1));
            }

            WebResourceRoot root = getWebResourceRoot(tempDir.toFile());
            root.start();
            try {
                WebResource resource = root.getResource("/index.jsp");
                Assert.assertTrue(resource.exists());

                resource = root.getResource("/index.jsp::$DATA");
                Assert.assertFalse(resource.exists());
            } finally {
                root.stop();
                root.destroy();
            }
        } finally {
            ExpandWar.delete(tempDir.toFile());
        }
    }


    /*
     * Symbolic links are not followed unless linking is allowed. The resource
     * is not found and, since the link was probably created for a reason, a
     * warning is logged.
     */
    @Test
    public void testSymlinkNotFollowedAndLogged() throws Exception {
        // Symbolic links
        Assume.assumeFalse(JrePlatform.IS_WINDOWS);

        Logger logger = Logger.getLogger(AbstractFileResourceSet.class.getName());
        TesterLogValidationFilter filter = new TesterLogValidationFilter(
                Level.WARNING, "was not loaded as the canonical path", null);
        logger.setFilter(filter);

        Path tempDir = Files.createTempDirectory("test", new FileAttribute[0]);
        try {
            File target = new File(tempDir.toFile(), "target.txt");
            Files.write(target.toPath(), "target".getBytes(StandardCharsets.ISO_8859_1));
            Files.createSymbolicLink(new File(tempDir.toFile(), "link.txt").toPath(),
                    target.toPath(), new FileAttribute[0]);

            WebResourceRoot root = getWebResourceRoot(tempDir.toFile());
            root.start();
            try {
                Assert.assertTrue(root.getResource("/target.txt").exists());
                Assert.assertEquals(0, filter.getMessageCount());

                Assert.assertFalse(root.getResource("/link.txt").exists());
                Assert.assertEquals(1, filter.getMessageCount());
            } finally {
                root.stop();
                root.destroy();
            }
        } finally {
            logger.setFilter(null);
            ExpandWar.delete(tempDir.toFile());
        }
    }


    private void doTestInvalidWindowsFilename(String name, boolean expected) throws Exception {
        Method m = AbstractFileResourceSet.class.getDeclaredMethod(
                "isInvalidWindowsFilename", String.class);
        m.setAccessible(true);
        Boolean result = (Boolean) m.invoke(new DirResourceSet(), name);
        Assert.assertEquals("[" + name + "]", Boolean.valueOf(expected), result);
    }


    private WebResourceRoot getWebResourceRoot(File baseDir) {
        TesterWebResourceRoot root = new TesterWebResourceRoot();
        DirResourceSet webResourceSet =
                new DirResourceSet(root, "/", baseDir.getAbsolutePath(), "/");
        root.setMainResources(webResourceSet);
        return root;
    }
}

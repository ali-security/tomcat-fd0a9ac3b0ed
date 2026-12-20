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
package org.apache.catalina.session;

import java.io.BufferedOutputStream;
import java.io.File;
import java.io.FileOutputStream;
import java.io.IOException;
import java.io.ObjectOutputStream;

import org.junit.After;
import org.junit.Assert;
import org.junit.Before;
import org.junit.Test;

import org.apache.catalina.Context;
import org.apache.catalina.Host;
import org.apache.catalina.Session;
import org.apache.catalina.startup.LoggingBaseTest;
import org.apache.tomcat.unittest.TesterContext;
import org.apache.tomcat.unittest.TesterHost;

public class TestFileStore extends LoggingBaseTest {

    private File storageDir;
    private PersistentManager manager;
    private FileStore store;


    @Before
    public void setUpStore() throws Exception {
        storageDir = new File(getTemporaryDirectory(), "sessions");
        Assert.assertTrue(storageDir.mkdirs());

        store = new FileStore();
        store.setDirectory(storageDir.getAbsolutePath());

        manager = new PersistentManager();
        manager.setSaveOnRestart(false);
        manager.setStore(store);

        Host host = new TesterHost();
        Context context = new TesterContext();
        context.setParent(host);
        manager.setContext(context);

        manager.start();
    }


    @After
    public void tearDownStore() throws Exception {
        manager.stop();
    }


    @Test
    public void testLoadInsideStorageDirectory() throws Exception {
        writeSessionFile(new File(storageDir, "valid.session"), "valid");

        Session session = store.load("valid");
        Assert.assertNotNull(session);
        Assert.assertEquals("valid", session.getIdInternal());
    }


    /*
     * CVE-2020-9484: A session ID containing a path traversal sequence must not
     * cause a file outside of the storage directory to be deserialized.
     */
    @Test
    public void testLoadOutsideStorageDirectory() throws Exception {
        File attackerFile = new File(getTemporaryDirectory(), "attacker.session");
        writeSessionFile(attackerFile, "attacker");
        Assert.assertTrue(attackerFile.isFile());

        Session session = store.load("../attacker");
        Assert.assertNull(session);
    }


    /*
     * CVE-2021-25329: A file in a sibling directory whose name starts with the
     * name of the storage directory is still outside of the storage directory.
     */
    @Test
    public void testLoadSiblingOfStorageDirectory() throws Exception {
        File siblingDir = new File(getTemporaryDirectory(), storageDir.getName() + "-attacker");
        Assert.assertTrue(siblingDir.mkdirs());
        File attackerFile = new File(siblingDir, "attacker.session");
        writeSessionFile(attackerFile, "attacker");
        Assert.assertTrue(attackerFile.isFile());

        Session session = store.load("../" + siblingDir.getName() + "/attacker");
        Assert.assertNull(session);
    }


    @Test
    public void testRemoveSiblingOfStorageDirectory() throws Exception {
        File siblingDir = new File(getTemporaryDirectory(), storageDir.getName() + "-victim");
        Assert.assertTrue(siblingDir.mkdirs());
        File victimFile = new File(siblingDir, "victim.session");
        writeSessionFile(victimFile, "victim");
        Assert.assertTrue(victimFile.isFile());

        store.remove("../" + siblingDir.getName() + "/victim");
        Assert.assertTrue(victimFile.isFile());
    }


    @Test
    public void testRemoveOutsideStorageDirectory() throws Exception {
        File victimFile = new File(getTemporaryDirectory(), "victim.session");
        writeSessionFile(victimFile, "victim");
        Assert.assertTrue(victimFile.isFile());

        store.remove("../victim");
        Assert.assertTrue(victimFile.isFile());
    }


    @Test
    public void testSaveOutsideStorageDirectory() throws Exception {
        File targetFile = new File(getTemporaryDirectory(), "target.session");
        Assert.assertFalse(targetFile.exists());

        StandardSession session = createSession("../target");
        store.save(session);
        Assert.assertFalse(targetFile.exists());
    }


    private StandardSession createSession(String id) {
        StandardSession session = (StandardSession) manager.createEmptySession();
        session.setValid(true);
        session.setCreationTime(System.currentTimeMillis());
        session.setMaxInactiveInterval(-1);
        session.setId(id, false);
        // Only the persisted form is required
        manager.remove(session);
        return session;
    }


    private void writeSessionFile(File file, String id) throws IOException {
        StandardSession session = createSession(id);
        try (FileOutputStream fos = new FileOutputStream(file);
                ObjectOutputStream oos = new ObjectOutputStream(new BufferedOutputStream(fos))) {
            session.writeObjectData(oos);
        }
    }
}

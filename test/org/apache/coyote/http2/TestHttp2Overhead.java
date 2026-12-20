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
package org.apache.coyote.http2;

import java.io.IOException;

import org.junit.Assert;
import org.junit.Test;

/**
 * A client that sends a large number of 'overhead' frames (SETTINGS, PING,
 * PRIORITY) without making requests consumes server resources without doing
 * any useful work. Such a connection must be closed with an ENHANCE_YOUR_CALM
 * error (CVE-2019-0199).
 */
public class TestHttp2Overhead extends Http2TestBase {

    private static final int ATTACK_FRAME_COUNT = 100;

    private static final byte[] PING_PAYLOAD = new byte[] { 1, 2, 3, 4, 5, 6, 7, 8 };


    @Test
    public void testExcessiveSettingsFrames() throws Exception {
        http2Connect();

        try {
            for (int i = 0; i < ATTACK_FRAME_COUNT; i++) {
                sendSettings(0, false, new SettingValue(Setting.MAX_FRAME_SIZE.getId(),
                        ConnectionSettingsBase.DEFAULT_MAX_FRAME_SIZE));
            }
            sendPing(0, false, PING_PAYLOAD);
        } catch (IOException ioe) {
            // Expected once the server has closed the connection
        }

        assertConnectionClosedForOverhead();
    }


    @Test
    public void testExcessivePingFrames() throws Exception {
        http2Connect();

        try {
            for (int i = 0; i < ATTACK_FRAME_COUNT; i++) {
                sendPing(0, false, PING_PAYLOAD);
            }
        } catch (IOException ioe) {
            // Expected once the server has closed the connection
        }

        String trace = output.getTrace();
        try {
            int frameCount = 0;
            while (!trace.contains("0-Goaway-") && frameCount < ATTACK_FRAME_COUNT + 10) {
                parser.readFrame(true);
                trace = output.getTrace();
                frameCount++;
            }
        } catch (IOException ioe) {
            // The server closed the connection
            trace = output.getTrace();
        }
        assertGoawayEnhanceYourCalm(trace);
    }


    /*
     * A small number of SETTINGS frames along with normal requests must not
     * trigger the overhead protection.
     */
    @Test
    public void testNormalUsageAllowed() throws Exception {
        http2Connect();

        for (int i = 0; i < 5; i++) {
            sendSettings(0, false, new SettingValue(Setting.MAX_FRAME_SIZE.getId(),
                    ConnectionSettingsBase.DEFAULT_MAX_FRAME_SIZE));
            int streamId = 3 + (2 * i);
            sendSimpleGetRequest(streamId);
            String trace;
            int frameCount = 0;
            do {
                parser.readFrame(true);
                trace = output.getTrace();
                frameCount++;
            } while (!trace.contains(streamId + "-EndOfStream") && !trace.contains("0-Goaway-") &&
                    frameCount < 100);
            Assert.assertFalse(trace, trace.contains("0-Goaway-"));
            Assert.assertTrue(trace, trace.contains(streamId + "-EndOfStream"));
            output.clearTrace();
        }
    }


    private void assertConnectionClosedForOverhead() throws Exception {
        String trace = output.getTrace();
        try {
            // Read until the server closes the connection or responds to the
            // PING sent after the SETTINGS frames.
            while (!trace.contains("0-Goaway-") && !trace.contains("0-Ping-Ack-")) {
                parser.readFrame(true);
                trace = output.getTrace();
            }
        } catch (IOException ioe) {
            // The server closed the connection
            trace = output.getTrace();
        }

        // If the PING was acknowledged the server continued to process frames
        // after the overhead limit should have been exceeded.
        Assert.assertFalse("Connection was not closed: " + trace, trace.contains("0-Ping-Ack-"));
        assertGoawayEnhanceYourCalm(trace);
    }


    private static void assertGoawayEnhanceYourCalm(String trace) {
        int goawayStart = trace.indexOf("0-Goaway-");
        Assert.assertTrue("No GOAWAY received: " + trace, goawayStart > -1);
        String goaway = trace.substring(goawayStart);
        Assert.assertTrue(goaway, goaway.matches(
                "(?s)0-Goaway-\\[\\d+\\]-\\[" + Http2Error.ENHANCE_YOUR_CALM.getCode() + "\\]-\\[.*"));
    }
}

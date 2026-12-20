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
package org.apache.coyote;

import java.io.IOException;
import java.lang.reflect.Field;
import java.nio.channels.SocketChannel;
import java.util.Map;

import org.junit.Assert;
import org.junit.Test;

import org.apache.coyote.http11.Http11NioProtocol;
import org.apache.juli.logging.Log;
import org.apache.juli.logging.LogFactory;
import org.apache.tomcat.util.buf.ByteChunk;
import org.apache.tomcat.util.net.AbstractEndpoint;
import org.apache.tomcat.util.net.AbstractEndpoint.Handler.SocketState;
import org.apache.tomcat.util.net.NioChannel;
import org.apache.tomcat.util.net.NioEndpoint;
import org.apache.tomcat.util.net.SocketEvent;
import org.apache.tomcat.util.net.SocketWrapperBase;

/**
 * Async timeouts are calculated on a dedicated thread and then dispatched. If
 * the application completes the async request and a new async request starts
 * on the same connection (and therefore the same processor) before the
 * dispatched timeout is processed, the stale timeout must not be applied to
 * the new async request.
 */
public class TestAsyncTimeoutGeneration {

    @Test
    public void testGeneration() {
        TesterProcessor processor = new TesterProcessor();
        AsyncStateMachine asm = processor.asyncStateMachine;

        long generation = asm.getCurrentGeneration();

        // First async cycle
        startAsync(processor);
        Assert.assertEquals(generation + 1, asm.getCurrentGeneration());

        // Async timeout fires for the first cycle
        processor.timeoutAsync(-1);
        Assert.assertTrue(processor.checkAsyncTimeoutGeneration());

        // Application completes the first cycle and a new one starts
        completeAsync(processor);
        startAsync(processor);
        Assert.assertEquals(generation + 2, asm.getCurrentGeneration());

        // The timeout triggered for the first cycle is now stale
        Assert.assertFalse(processor.checkAsyncTimeoutGeneration());

        // A timeout for the current cycle is not stale
        processor.timeoutAsync(-1);
        Assert.assertTrue(processor.checkAsyncTimeoutGeneration());
    }


    @Test
    public void testStaleAsyncTimeoutIgnored() throws Exception {
        Http11NioProtocol protocol = new Http11NioProtocol();
        AbstractEndpoint.Handler<NioChannel> handler =
                ((AbstractProtocol<NioChannel>) protocol).getHandler();

        // An open, unconnected channel: the handler checks the connection
        // is still open when it hands the processor back
        SocketChannel sc = SocketChannel.open();
        NioChannel channel = new NioChannel(sc, null);
        SocketWrapperBase<NioChannel> wrapper =
                new NioEndpoint.NioSocketWrapper(channel, new NioEndpoint());

        TesterProcessor processor = new TesterProcessor();

        // Associate the processor with the connection. Later fixes key the
        // connections map by the socket wrapper instead of the socket, so
        // register the processor under both.
        Field connectionsField =
                AbstractProtocol.ConnectionHandler.class.getDeclaredField("connections");
        connectionsField.setAccessible(true);
        @SuppressWarnings("unchecked")
        Map<Object,Processor> connections =
                (Map<Object,Processor>) connectionsField.get(handler);
        connections.put(channel, processor);
        connections.put(wrapper, processor);

        // First async request on the connection
        startAsync(processor);

        // The async timeout fires for the first request and is dispatched
        processor.timeoutAsync(-1);

        // Before the dispatched timeout is processed, the application
        // completes the first request and a second async request starts on
        // the same connection
        completeAsync(processor);
        startAsync(processor);

        // The stale timeout is processed. It must not be applied to the second
        // async request.
        SocketState state = handler.process(wrapper, SocketEvent.TIMEOUT);
        Assert.assertEquals(SocketState.OPEN, state);
        Assert.assertEquals(0, processor.getProcessCount());
        Assert.assertTrue(processor.isAsync());

        // A timeout for the second async request must still be processed
        processor.timeoutAsync(-1);
        state = handler.process(wrapper, SocketEvent.TIMEOUT);
        Assert.assertEquals(SocketState.LONG, state);
        Assert.assertEquals(1, processor.getProcessCount());

        sc.close();
    }


    private static void startAsync(TesterProcessor processor) {
        processor.asyncStateMachine.asyncStart(new TesterAsyncContextCallback());
        processor.asyncStateMachine.asyncPostProcess();
        Assert.assertTrue(processor.isAsync());
    }


    private static void completeAsync(TesterProcessor processor) {
        processor.asyncStateMachine.asyncComplete();
        processor.asyncStateMachine.asyncPostProcess();
        Assert.assertFalse(processor.isAsync());
    }


    private static class TesterAsyncContextCallback implements AsyncContextCallback {

        @Override
        public void fireOnComplete() {
            // NO-OP
        }
    }


    private static class TesterProcessor extends AbstractProcessor {

        private static final Log log = LogFactory.getLog(TesterProcessor.class);

        private volatile int processCount = 0;

        public TesterProcessor() {
            super(null);
        }

        public int getProcessCount() {
            return processCount;
        }

        @Override
        public SocketState process(SocketWrapperBase<?> socketWrapper,
                SocketEvent status) throws IOException {
            processCount++;
            return SocketState.LONG;
        }

        @Override
        protected SocketState service(SocketWrapperBase<?> socketWrapper)
                throws IOException {
            return SocketState.CLOSED;
        }

        @Override
        protected Log getLog() {
            return log;
        }

        @Override
        public void pause() {
            // NO-OP
        }

        @Override
        protected void prepareResponse() throws IOException {
            // NO-OP
        }

        @Override
        protected void finishResponse() throws IOException {
            // NO-OP
        }

        @Override
        protected void ack() {
            // NO-OP
        }

        @Override
        protected void flush() throws IOException {
            // NO-OP
        }

        @Override
        protected int available(boolean doRead) {
            return 0;
        }

        @Override
        protected void setRequestBody(ByteChunk body) {
            // NO-OP
        }

        @Override
        protected void setSwallowResponse() {
            // NO-OP
        }

        @Override
        protected void disableSwallowRequest() {
            // NO-OP
        }

        @Override
        protected boolean isRequestBodyFullyRead() {
            return true;
        }

        @Override
        protected void registerReadInterest() {
            // NO-OP
        }

        @Override
        protected boolean isReady() {
            return true;
        }

        @Override
        protected boolean flushBufferedWrite() throws IOException {
            return false;
        }

        @Override
        protected SocketState dispatchEndRequest() {
            return SocketState.CLOSED;
        }
    }
}

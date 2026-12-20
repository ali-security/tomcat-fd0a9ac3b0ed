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
import java.nio.ByteBuffer;
import java.util.ArrayDeque;
import java.util.ArrayList;
import java.util.Deque;
import java.util.List;
import java.util.concurrent.Callable;
import java.util.concurrent.CyclicBarrier;
import java.util.concurrent.ExecutorService;
import java.util.concurrent.Executors;
import java.util.concurrent.Future;
import java.util.concurrent.TimeUnit;

import org.junit.Assert;
import org.junit.Test;

import org.apache.juli.logging.Log;
import org.apache.juli.logging.LogFactory;
import org.apache.tomcat.util.net.AbstractEndpoint.Handler.SocketState;
import org.apache.tomcat.util.net.ApplicationBufferHandler;
import org.apache.tomcat.util.net.NioChannel;
import org.apache.tomcat.util.net.NioEndpoint;
import org.apache.tomcat.util.net.SSLHostConfig;
import org.apache.tomcat.util.net.SSLSupport;
import org.apache.tomcat.util.net.SendfileDataBase;
import org.apache.tomcat.util.net.SendfileState;
import org.apache.tomcat.util.net.SocketEvent;
import org.apache.tomcat.util.net.SocketWrapperBase;

/**
 * Tests for CVE-2021-43980. A processor must not be recycled (and handed to
 * another connection) while it is still being used. The connection handler
 * takes complete ownership of the processor while it is processing so that a
 * concurrent {@link AbstractProtocol.ConnectionHandler#release(SocketWrapperBase)}
 * - the endpoint closing the connection from another thread - cannot recycle
 * it.
 */
public class TestAbstractProtocol {

    /**
     * The endpoint releasing a connection (e.g. because it was closed by the
     * client) from another thread while the connection is being processed must
     * not recycle the processor that is in use. If it did, the processor could
     * be handed to a second connection while the first is still using it, with
     * responses (or part responses) going to the wrong client.
     */
    @Test
    public void testConcurrentReleaseDoesNotRecycleProcessorInUse() throws Exception {
        TesterProtocol protocol = new TesterProtocol();
        final AbstractProtocol.ConnectionHandler<NioChannel> handler =
                new AbstractProtocol.ConnectionHandler<>(protocol);

        final TesterSocketWrapper wrapper = new TesterSocketWrapper();
        TesterSocketWrapper otherWrapper = new TesterSocketWrapper();

        final TesterRecyclableProcessor inUse = new TesterRecyclableProcessor(SocketState.LONG);
        TesterRecyclableProcessor spare = new TesterRecyclableProcessor(SocketState.LONG);
        protocol.addProcessor(inUse);
        protocol.addProcessor(spare);

        // While 'inUse' is processing, another thread (e.g. the poller handling
        // a closed connection) releases the wrapper.
        inUse.setWhileProcessing(new Runnable() {
            @Override
            public void run() {
                Thread other = new Thread() {
                    @Override
                    public void run() {
                        handler.release(wrapper);
                    }
                };
                other.start();
                try {
                    other.join(10000);
                } catch (InterruptedException e) {
                    Thread.currentThread().interrupt();
                }
                inUse.recycleCountAfterConcurrentRelease = inUse.getRecycleCount();
            }
        });

        Assert.assertEquals(SocketState.LONG, handler.process(wrapper, SocketEvent.OPEN_READ));

        Assert.assertEquals("The processor was recycled while it was still in use",
                0, inUse.recycleCountAfterConcurrentRelease);
        Assert.assertEquals(0, inUse.getRecycleCount());

        // A second connection must not be given the processor that is in use
        Assert.assertEquals(SocketState.LONG, handler.process(otherWrapper, SocketEvent.OPEN_READ));
        Assert.assertEquals(1, inUse.getProcessCount());
        Assert.assertSame(wrapper, inUse.getLastWrapper());
        Assert.assertEquals(1, spare.getProcessCount());
        Assert.assertSame(otherWrapper, spare.getLastWrapper());

        // The processor remains associated with the first connection
        inUse.setWhileProcessing(null);
        Assert.assertEquals(SocketState.LONG, handler.process(wrapper, SocketEvent.OPEN_READ));
        Assert.assertEquals(2, inUse.getProcessCount());
        Assert.assertEquals(1, spare.getProcessCount());
    }


    /**
     * While the handler is processing an event the processor belongs to the
     * handler so releasing the connection does not reach it. Afterwards it is
     * either associated with the connection again (the connection continues to
     * need it) or it has been released exactly once.
     */
    @Test
    public void testProcessorOwnershipAfterProcessing() throws Exception {
        // LONG: processor stays associated with the connection
        TesterProtocol protocol = new TesterProtocol();
        AbstractProtocol.ConnectionHandler<NioChannel> handler =
                new AbstractProtocol.ConnectionHandler<>(protocol);
        TesterSocketWrapper wrapper = new TesterSocketWrapper();
        TesterRecyclableProcessor longProcessor = new TesterRecyclableProcessor(SocketState.LONG);
        protocol.addProcessor(longProcessor);
        Assert.assertEquals(SocketState.LONG, handler.process(wrapper, SocketEvent.OPEN_READ));
        Assert.assertEquals(0, longProcessor.getRecycleCount());
        handler.release(wrapper);
        Assert.assertEquals(1, longProcessor.getRecycleCount());

        // OPEN: processor released and no longer associated with the connection
        protocol = new TesterProtocol();
        handler = new AbstractProtocol.ConnectionHandler<>(protocol);
        wrapper = new TesterSocketWrapper();
        TesterRecyclableProcessor openProcessor = new TesterRecyclableProcessor(SocketState.OPEN);
        protocol.addProcessor(openProcessor);
        Assert.assertEquals(SocketState.OPEN, handler.process(wrapper, SocketEvent.OPEN_READ));
        Assert.assertEquals(1, openProcessor.getRecycleCount());
        handler.release(wrapper);
        Assert.assertEquals(1, openProcessor.getRecycleCount());

        // CLOSED: processor released and no longer associated with the connection
        protocol = new TesterProtocol();
        handler = new AbstractProtocol.ConnectionHandler<>(protocol);
        wrapper = new TesterSocketWrapper();
        TesterRecyclableProcessor closedProcessor = new TesterRecyclableProcessor(SocketState.CLOSED);
        protocol.addProcessor(closedProcessor);
        Assert.assertEquals(SocketState.CLOSED, handler.process(wrapper, SocketEvent.OPEN_READ));
        Assert.assertEquals(1, closedProcessor.getRecycleCount());
        handler.release(wrapper);
        Assert.assertEquals(1, closedProcessor.getRecycleCount());
    }


    /**
     * Releasing a connection recycles the processor associated with it exactly
     * once however many threads release the connection concurrently.
     */
    @Test
    public void testConcurrentReleaseRecyclesProcessorOnce() throws Exception {
        final int threadCount = 8;
        ExecutorService executor = Executors.newFixedThreadPool(threadCount);
        try {
            for (int round = 0; round < 50; round++) {
                TesterProtocol protocol = new TesterProtocol();
                final AbstractProtocol.ConnectionHandler<NioChannel> handler =
                        new AbstractProtocol.ConnectionHandler<>(protocol);
                final TesterSocketWrapper wrapper = new TesterSocketWrapper();
                TesterRecyclableProcessor processor = new TesterRecyclableProcessor(SocketState.LONG);
                protocol.addProcessor(processor);
                Assert.assertEquals(SocketState.LONG, handler.process(wrapper, SocketEvent.OPEN_READ));

                final CyclicBarrier barrier = new CyclicBarrier(threadCount);
                List<Future<Void>> results = new ArrayList<>();
                for (int i = 0; i < threadCount; i++) {
                    results.add(executor.submit(new Callable<Void>() {
                        @Override
                        public Void call() throws Exception {
                            barrier.await(10, TimeUnit.SECONDS);
                            handler.release(wrapper);
                            return null;
                        }
                    }));
                }
                for (Future<Void> result : results) {
                    result.get(10, TimeUnit.SECONDS);
                }
                Assert.assertEquals("The processor must be recycled exactly once",
                        1, processor.getRecycleCount());
            }
        } finally {
            executor.shutdownNow();
        }
    }


    /**
     * A timeout event that turns out not to be required is a NO-OP. It must
     * leave the processor associated with the connection so that the next
     * event for the connection is processed by the same processor.
     */
    @Test
    public void testNoOpTimeoutKeepsProcessorAssociatedWithConnection() throws Exception {
        TesterProtocol protocol = new TesterProtocol();
        AbstractProtocol.ConnectionHandler<NioChannel> handler =
                new AbstractProtocol.ConnectionHandler<>(protocol);
        TesterSocketWrapper wrapper = new TesterSocketWrapper();

        // Neither async nor an upgrade so a timeout is not required
        TesterRecyclableProcessor processor = new TesterRecyclableProcessor(SocketState.LONG);
        protocol.addProcessor(processor);
        Assert.assertEquals(SocketState.LONG, handler.process(wrapper, SocketEvent.OPEN_READ));

        Assert.assertEquals(SocketState.OPEN, handler.process(wrapper, SocketEvent.TIMEOUT));
        Assert.assertEquals(1, processor.getProcessCount());
        Assert.assertEquals(0, processor.getRecycleCount());

        // Next event uses the same processor (the factory is empty)
        Assert.assertEquals(SocketState.LONG, handler.process(wrapper, SocketEvent.OPEN_READ));
        Assert.assertEquals(2, processor.getProcessCount());

        handler.release(wrapper);
        Assert.assertEquals(1, processor.getRecycleCount());
    }


    /**
     * If the connection is closed - and released by the endpoint - while the
     * handler owns the processor, the processor must still be released exactly
     * once rather than being retained for a connection that no longer exists.
     */
    @Test
    public void testCloseWhileProcessingReleasesProcessorOnce() throws Exception {
        TesterProtocol protocol = new TesterProtocol();
        final AbstractProtocol.ConnectionHandler<NioChannel> handler =
                new AbstractProtocol.ConnectionHandler<>(protocol);
        final TesterSocketWrapper wrapper = new TesterSocketWrapper();

        final TesterRecyclableProcessor processor = new TesterRecyclableProcessor(SocketState.LONG);
        protocol.addProcessor(processor);
        processor.setWhileProcessing(new Runnable() {
            @Override
            public void run() {
                // The endpoint closes the connection
                handler.release(wrapper);
                try {
                    wrapper.close();
                } catch (IOException e) {
                    throw new IllegalStateException(e);
                }
                processor.recycleCountAfterConcurrentRelease = processor.getRecycleCount();
            }
        });

        Assert.assertEquals(SocketState.LONG, handler.process(wrapper, SocketEvent.OPEN_READ));
        Assert.assertEquals("The processor was recycled while it was still in use",
                0, processor.recycleCountAfterConcurrentRelease);
        Assert.assertEquals(1, processor.getRecycleCount());

        handler.release(wrapper);
        Assert.assertEquals(1, processor.getRecycleCount());
    }


    /**
     * A processor that counts how often it is used and recycled.
     */
    private static class TesterRecyclableProcessor implements Processor {

        private final SocketState result;
        private volatile Runnable whileProcessing = null;
        private volatile int processCount = 0;
        private volatile int recycleCount = 0;
        private volatile SocketWrapperBase<?> lastWrapper = null;
        volatile int recycleCountAfterConcurrentRelease = -1;

        TesterRecyclableProcessor(SocketState result) {
            this.result = result;
        }

        void setWhileProcessing(Runnable whileProcessing) {
            this.whileProcessing = whileProcessing;
        }

        int getProcessCount() {
            return processCount;
        }

        int getRecycleCount() {
            return recycleCount;
        }

        SocketWrapperBase<?> getLastWrapper() {
            return lastWrapper;
        }

        @Override
        public SocketState process(SocketWrapperBase<?> socketWrapper, SocketEvent status) {
            processCount++;
            lastWrapper = socketWrapper;
            Runnable r = whileProcessing;
            if (r != null) {
                r.run();
            }
            return result;
        }

        @Override
        public UpgradeToken getUpgradeToken() {
            return null;
        }

        @Override
        public ByteBuffer getLeftoverInput() {
            return null;
        }

        @Override
        public synchronized void recycle() {
            recycleCount++;
        }

        @Override
        public boolean isUpgrade() {
            // Must be false so that release() returns this processor to the
            // pool of recycled processors, as it does for Http11Processor.
            return false;
        }

        @Override
        public boolean isAsync() {
            return false;
        }

        @Override
        public void timeoutAsync(long now) {
            // NO-OP
        }

        @Override
        public Request getRequest() {
            return null;
        }

        @Override
        public void setSslSupport(SSLSupport sslSupport) {
            // NO-OP
        }

        @Override
        public void pause() {
            // NO-OP
        }

        @Override
        public boolean checkAsyncTimeoutGeneration() {
            return false;
        }
    }


    /**
     * Minimal protocol that hands out the configured processors and fails the
     * test if more processors are requested.
     */
    private static class TesterProtocol extends AbstractProtocol<NioChannel> {

        private static final Log log = LogFactory.getLog(TesterProtocol.class);

        private final Deque<Processor> processors = new ArrayDeque<>();

        TesterProtocol() {
            super(new NioEndpoint());
        }

        void addProcessor(Processor processor) {
            processors.add(processor);
        }

        @Override
        protected Log getLog() {
            return log;
        }

        @Override
        protected String getNamePrefix() {
            return "tester";
        }

        @Override
        protected String getProtocolName() {
            return "Tester";
        }

        @Override
        protected UpgradeProtocol getNegotiatedProtocol(String name) {
            return null;
        }

        @Override
        protected UpgradeProtocol getUpgradeProtocol(String name) {
            return null;
        }

        @Override
        protected synchronized Processor createProcessor() {
            Processor processor = processors.poll();
            if (processor == null) {
                throw new IllegalStateException("A new processor should not be required");
            }
            return processor;
        }

        @Override
        protected Processor createUpgradeProcessor(SocketWrapperBase<?> socket,
                UpgradeToken upgradeToken) {
            throw new IllegalStateException();
        }

        @Override
        public void addSslHostConfig(SSLHostConfig sslHostConfig) {
            // NO-OP
        }

        @Override
        public SSLHostConfig[] findSslHostConfigs() {
            return new SSLHostConfig[0];
        }

        @Override
        public void addUpgradeProtocol(UpgradeProtocol upgradeProtocol) {
            // NO-OP
        }

        @Override
        public UpgradeProtocol[] findUpgradeProtocols() {
            return new UpgradeProtocol[0];
        }
    }


    private static class TesterSocketWrapper extends SocketWrapperBase<NioChannel> {

        TesterSocketWrapper() {
            super(null, new NioEndpoint());
        }

        @Override
        public int read(boolean block, byte[] b, int off, int len) throws IOException {
            return 0;
        }

        @Override
        public int read(boolean block, ByteBuffer to) throws IOException {
            return 0;
        }

        @Override
        public boolean isReadyForRead() throws IOException {
            return false;
        }

        @Override
        public void setAppReadBufHandler(ApplicationBufferHandler handler) {
            // NO-OP
        }

        @Override
        protected void doClose() {
            // NO-OP
        }

        @Override
        protected void doWrite(boolean block, ByteBuffer from) throws IOException {
            // NO-OP
        }

        @Override
        public void registerReadInterest() {
            // NO-OP
        }

        @Override
        public void registerWriteInterest() {
            // NO-OP
        }

        @Override
        public SendfileDataBase createSendfileData(String filename, long pos, long length) {
            return null;
        }

        @Override
        public SendfileState processSendfile(SendfileDataBase sendfileData) {
            return null;
        }

        @Override
        public void doClientAuth(SSLSupport sslSupport) {
            // NO-OP
        }

        @Override
        public SSLSupport getSslSupport(String clientCertProvider) {
            return null;
        }

        @Override
        protected void populateRemoteHost() {
            // NO-OP
        }

        @Override
        protected void populateRemoteAddr() {
            // NO-OP
        }

        @Override
        protected void populateRemotePort() {
            // NO-OP
        }

        @Override
        protected void populateLocalName() {
            // NO-OP
        }

        @Override
        protected void populateLocalAddr() {
            // NO-OP
        }

        @Override
        protected void populateLocalPort() {
            // NO-OP
        }
    }
}

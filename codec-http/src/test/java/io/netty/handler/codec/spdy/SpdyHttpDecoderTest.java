/*
 * Copyright 2026 The Netty Project
 *
 * The Netty Project licenses this file to you under the Apache License,
 * version 2.0 (the "License"); you may not use this file except in compliance
 * with the License. You may obtain a copy of the License at:
 *
 *   https://www.apache.org/licenses/LICENSE-2.0
 *
 * Unless required by applicable law or agreed to in writing, software
 * distributed under the License is distributed on an "AS IS" BASIS, WITHOUT
 * WARRANTIES OR CONDITIONS OF ANY KIND, either express or implied. See the
 * License for the specific language governing permissions and limitations
 * under the License.
 */
package io.netty.handler.codec.spdy;

import io.netty.buffer.Unpooled;
import io.netty.channel.embedded.EmbeddedChannel;
import io.netty.handler.codec.TooLongFrameException;
import io.netty.handler.codec.http.DefaultHttpHeadersFactory;
import io.netty.handler.codec.http.FullHttpMessage;
import io.netty.handler.codec.http.FullHttpRequest;
import org.junit.jupiter.api.Test;
import org.junit.jupiter.api.function.Executable;

import java.util.HashMap;
import java.util.Map;

import static org.junit.jupiter.api.Assertions.assertEquals;
import static org.junit.jupiter.api.Assertions.assertFalse;
import static org.junit.jupiter.api.Assertions.assertNotNull;
import static org.junit.jupiter.api.Assertions.assertNotSame;
import static org.junit.jupiter.api.Assertions.assertSame;
import static org.junit.jupiter.api.Assertions.assertThrows;
import static org.junit.jupiter.api.Assertions.assertTrue;
import static org.junit.jupiter.api.Assertions.fail;

/**
 * Verifies that {@link SpdyHttpDecoder} never leaks the partially aggregated {@link FullHttpMessage}s it buffers
 * while waiting for the rest of a stream.
 */
public class SpdyHttpDecoderTest {

    private static final int CLIENT_STREAM_ID = 1;
    private static final int SERVER_STREAM_ID = 2;
    private static final int MAX_CONTENT_LENGTH = 1024;

    private final Map<Integer, FullHttpMessage> messageMap = new HashMap<Integer, FullHttpMessage>();

    private SpdyHttpDecoder newDecoder(int maxContentLength) {
        return new SpdyHttpDecoder(SpdyVersion.SPDY_3_1, maxContentLength, messageMap);
    }

    private static SpdySynStreamFrame newSynStreamFrame(int streamId) {
        SpdySynStreamFrame frame = new DefaultSpdySynStreamFrame(streamId, 0, (byte) 0);
        frame.setLast(false);
        SpdyHeaders headers = frame.headers();
        headers.set(SpdyHeaders.HttpNames.METHOD, "POST");
        headers.set(SpdyHeaders.HttpNames.PATH, "/upload");
        headers.set(SpdyHeaders.HttpNames.VERSION, "HTTP/1.1");
        headers.set(SpdyHeaders.HttpNames.HOST, "example.com");
        headers.set(SpdyHeaders.HttpNames.SCHEME, "https");
        return frame;
    }

    private static SpdySynReplyFrame newSynReplyFrame(int streamId) {
        SpdySynReplyFrame frame = new DefaultSpdySynReplyFrame(streamId);
        frame.setLast(false);
        SpdyHeaders headers = frame.headers();
        headers.set(SpdyHeaders.HttpNames.STATUS, "200");
        headers.set(SpdyHeaders.HttpNames.VERSION, "HTTP/1.1");
        return frame;
    }

    private static SpdyHeadersFrame newPushedHeadersFrame(int streamId) {
        SpdyHeadersFrame frame = new DefaultSpdyHeadersFrame(streamId);
        frame.setLast(false);
        SpdyHeaders headers = frame.headers();
        headers.set(SpdyHeaders.HttpNames.STATUS, "200");
        headers.set(SpdyHeaders.HttpNames.VERSION, "HTTP/1.1");
        return frame;
    }

    private FullHttpMessage bufferHalfBuiltRequest(EmbeddedChannel channel) {
        // A SYN_STREAM without FIN makes the decoder buffer the request until DATA frames complete it.
        assertFalse(channel.writeInbound(newSynStreamFrame(CLIENT_STREAM_ID)));
        FullHttpMessage pending = messageMap.get(CLIENT_STREAM_ID);
        assertNotNull(pending);
        assertEquals(1, pending.refCnt());
        return pending;
    }

    @Test
    public void rstStreamMustReleasePendingMessage() {
        EmbeddedChannel channel = new EmbeddedChannel(newDecoder(MAX_CONTENT_LENGTH));
        FullHttpMessage pending = bufferHalfBuiltRequest(channel);

        assertFalse(channel.writeInbound(new DefaultSpdyRstStreamFrame(CLIENT_STREAM_ID, SpdyStreamStatus.CANCEL)));

        assertTrue(messageMap.isEmpty());
        assertEquals(0, pending.refCnt());
        assertFalse(channel.finish());
    }

    @Test
    public void rstStreamMustReleasePendingPushedResponse() {
        EmbeddedChannel channel = new EmbeddedChannel(newDecoder(MAX_CONTENT_LENGTH));

        // A HEADERS frame without FIN on a server stream starts buffering a pushed response.
        assertFalse(channel.writeInbound(newPushedHeadersFrame(SERVER_STREAM_ID)));
        FullHttpMessage pending = messageMap.get(SERVER_STREAM_ID);
        assertNotNull(pending);
        assertEquals(1, pending.refCnt());

        assertFalse(channel.writeInbound(new DefaultSpdyRstStreamFrame(SERVER_STREAM_ID, SpdyStreamStatus.CANCEL)));

        assertTrue(messageMap.isEmpty());
        assertEquals(0, pending.refCnt());
        assertFalse(channel.finish());
    }

    @Test
    public void contentLengthExceededMustReleasePendingMessage() {
        EmbeddedChannel channel = new EmbeddedChannel(newDecoder(16));
        FullHttpMessage pending = bufferHalfBuiltRequest(channel);

        try {
            channel.writeInbound(new DefaultSpdyDataFrame(CLIENT_STREAM_ID, Unpooled.wrappedBuffer(new byte[32])));
            fail("Expected " + TooLongFrameException.class.getSimpleName());
        } catch (TooLongFrameException expected) {
            // expected
        }

        assertTrue(messageMap.isEmpty());
        assertEquals(0, pending.refCnt());
        assertFalse(channel.finish());
    }

    @Test
    public void handlerRemovalMustReleasePendingMessage() {
        SpdyHttpDecoder decoder = newDecoder(MAX_CONTENT_LENGTH);
        EmbeddedChannel channel = new EmbeddedChannel(decoder);
        FullHttpMessage pending = bufferHalfBuiltRequest(channel);

        // Removing the decoder from a still open pipeline must not leak the buffered message.
        channel.pipeline().remove(decoder);
        assertTrue(channel.isOpen());

        assertTrue(messageMap.isEmpty());
        assertEquals(0, pending.refCnt());
        assertFalse(channel.finish());
    }

    @Test
    public void duplicateSynStreamMustReleaseReplacedMessage() {
        EmbeddedChannel channel = new EmbeddedChannel(newDecoder(MAX_CONTENT_LENGTH));
        FullHttpMessage first = bufferHalfBuiltRequest(channel);

        // A second SYN_STREAM for the same stream replaces the buffered message; the replaced one must be released.
        assertFalse(channel.writeInbound(newSynStreamFrame(CLIENT_STREAM_ID)));
        FullHttpMessage second = messageMap.get(CLIENT_STREAM_ID);
        assertNotNull(second);
        assertNotSame(first, second);
        assertEquals(0, first.refCnt());
        assertEquals(1, second.refCnt());

        assertFalse(channel.finish());
        assertEquals(0, second.refCnt());
    }

    @Test
    public void duplicateSynReplyMustReleaseReplacedMessage() {
        EmbeddedChannel channel = new EmbeddedChannel(newDecoder(MAX_CONTENT_LENGTH));

        assertFalse(channel.writeInbound(newSynReplyFrame(CLIENT_STREAM_ID)));
        FullHttpMessage first = messageMap.get(CLIENT_STREAM_ID);
        assertNotNull(first);
        assertEquals(1, first.refCnt());

        assertFalse(channel.writeInbound(newSynReplyFrame(CLIENT_STREAM_ID)));
        FullHttpMessage second = messageMap.get(CLIENT_STREAM_ID);
        assertNotNull(second);
        assertNotSame(first, second);
        assertEquals(0, first.refCnt());
        assertEquals(1, second.refCnt());

        assertFalse(channel.finish());
        assertEquals(0, second.refCnt());
    }

    @Test
    public void channelCloseMustReleasePendingMessage() {
        EmbeddedChannel channel = new EmbeddedChannel(newDecoder(MAX_CONTENT_LENGTH));
        FullHttpMessage pending = bufferHalfBuiltRequest(channel);

        assertFalse(channel.finish());

        assertTrue(messageMap.isEmpty());
        assertEquals(0, pending.refCnt());
    }

    @Test
    public void completedMessageMustNotBeReleased() {
        EmbeddedChannel channel = new EmbeddedChannel(newDecoder(MAX_CONTENT_LENGTH));
        FullHttpMessage pending = bufferHalfBuiltRequest(channel);

        SpdyDataFrame dataFrame = new DefaultSpdyDataFrame(CLIENT_STREAM_ID, Unpooled.wrappedBuffer(new byte[8]));
        dataFrame.setLast(true);
        assertTrue(channel.writeInbound(dataFrame));

        FullHttpRequest request = channel.readInbound();
        assertSame(pending, request);
        assertEquals(1, request.refCnt());
        assertEquals(8, request.content().readableBytes());
        assertTrue(messageMap.isEmpty());
        assertTrue(request.release());
        assertFalse(channel.finish());
    }

    @Test
    public void completedByTrailersMustNotBeReleased() {
        EmbeddedChannel channel = new EmbeddedChannel(newDecoder(MAX_CONTENT_LENGTH));
        FullHttpMessage pending = bufferHalfBuiltRequest(channel);

        // A HEADERS frame with FIN completes the buffered message; it must be forwarded, not released.
        SpdyHeadersFrame trailers = new DefaultSpdyHeadersFrame(CLIENT_STREAM_ID);
        trailers.setLast(true);
        trailers.headers().set("x-trailer", "value");
        assertTrue(channel.writeInbound(trailers));

        FullHttpRequest request = channel.readInbound();
        assertSame(pending, request);
        assertEquals(1, request.refCnt());
        assertEquals("value", request.headers().get("x-trailer"));
        assertTrue(messageMap.isEmpty());
        assertTrue(request.release());
        assertFalse(channel.finish());
    }

    /**
     * A non-final SYN_STREAM buffers a request while its body/trailers arrive later. Prior to the
     * fix, an attacker could keep the stream open and send an unbounded number of non-final HEADERS
     * frames, each appended verbatim to the buffered message with no cumulative cap, exhausting the
     * heap. The decoder must bound the total accumulated header size, mirroring the cap HTTP/2 places
     * on its decoded header list (see HpackDecoder/Http2CodecUtil#headerListSizeExceeded).
     */
    @Test
    public void testUnboundedHeaderAccumulationIsRejected() {
        int maxHeadersSize = 8192;
        int maxContentLength = 8192;
        Map<Integer, FullHttpMessage> messageMap = new HashMap<Integer, FullHttpMessage>();
        final EmbeddedChannel ch = new EmbeddedChannel(
            new SpdyHttpDecoder(SpdyVersion.SPDY_3_1, maxHeadersSize, maxContentLength, messageMap,
                DefaultHttpHeadersFactory.headersFactory(), DefaultHttpHeadersFactory.trailersFactory()));

        SpdySynStreamFrame synStream = new DefaultSpdySynStreamFrame(1, 0, (byte) 0);
        synStream.setLast(false);
        synStream.headers().set(":method", "GET");
        synStream.headers().set(":path", "/");
        synStream.headers().set(":version", "HTTP/1.1");
        synStream.headers().set(":scheme", "https");
        synStream.headers().set(":host", "netty.io");
        assertFalse(ch.writeInbound(synStream));

        assertTrue(messageMap.containsKey(1));

        try {
            assertThrows(TooLongFrameException.class, new Executable() {
                @Override
                public void execute() throws Throwable {
                    for (int frame = 0; frame < 1000; frame++) {
                        SpdyHeadersFrame headers = new DefaultSpdyHeadersFrame(1);
                        headers.setLast(false);
                        for (int i = 0; i < 100; i++) {
                            headers.headers().add("x-pad-" + frame + '-' + i, "v");
                        }
                        ch.writeInbound(headers);
                    }
                }
            });

            // The buffered message must be removed and released once the cumulative header
            // size guard trips, instead of being retained for the lifetime of the connection.
            assertFalse(messageMap.containsKey(1));
        } finally {
            ch.finishAndReleaseAll();
        }
    }

    @Test
    public void testHeadersWithinLimitAreAccepted() {
        int maxHeadersSize = 8192;
        int maxContentLength = 8192;
        EmbeddedChannel ch = new EmbeddedChannel(
                new SpdyHttpDecoder(SpdyVersion.SPDY_3_1, maxHeadersSize,
                    maxContentLength, new HashMap<Integer, FullHttpMessage>(),
                    DefaultHttpHeadersFactory.headersFactory(), DefaultHttpHeadersFactory.trailersFactory()));

        SpdySynStreamFrame synStream = new DefaultSpdySynStreamFrame(1, 0, (byte) 0);
        synStream.setLast(false);
        synStream.headers().set(":method", "GET");
        synStream.headers().set(":path", "/");
        synStream.headers().set(":version", "HTTP/1.1");
        synStream.headers().set(":scheme", "https");
        synStream.headers().set(":host", "netty.io");
        assertFalse(ch.writeInbound(synStream));

        SpdyHeadersFrame headers = new DefaultSpdyHeadersFrame(1);
        headers.setLast(true);
        headers.headers().add("x-small", "value");
        assertTrue(ch.writeInbound(headers));

        Object decoded = ch.readInbound();
        assertTrue(decoded instanceof FullHttpMessage);
        ((FullHttpMessage) decoded).release();

        ch.finishAndReleaseAll();
    }
}

/*
 * Copyright 2019 The Netty Project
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
package io.netty.handler.codec.http;

import com.aayushatharva.brotli4j.encoder.BrotliOutputStream;
import io.netty.buffer.ByteBuf;
import io.netty.buffer.Unpooled;
import io.netty.channel.ChannelHandler;
import io.netty.channel.ChannelHandlerContext;
import io.netty.channel.ChannelInboundHandlerAdapter;
import io.netty.channel.ChannelOutboundHandlerAdapter;
import io.netty.channel.embedded.EmbeddedChannel;
import io.netty.handler.codec.compression.Brotli;
import io.netty.handler.codec.compression.DecompressionException;
import io.netty.handler.codec.compression.SnappyFrameEncoder;
import io.netty.handler.codec.compression.ZlibCodecFactory;
import io.netty.handler.codec.compression.ZlibWrapper;
import io.netty.handler.codec.compression.Zstd;
import io.netty.util.ReferenceCountUtil;
import io.netty.util.internal.PlatformDependent;
import org.junit.jupiter.api.Test;
import org.junit.jupiter.api.condition.DisabledIf;
import org.junit.jupiter.api.function.Executable;

import java.io.ByteArrayOutputStream;
import java.io.IOException;
import java.util.concurrent.atomic.AtomicInteger;

import static org.junit.jupiter.api.Assertions.assertEquals;
import static org.junit.jupiter.api.Assertions.assertFalse;
import static org.junit.jupiter.api.Assertions.assertNotNull;
import static org.junit.jupiter.api.Assertions.assertNull;
import static org.junit.jupiter.api.Assertions.assertThrows;
import static org.junit.jupiter.api.Assertions.assertTrue;
import static org.junit.jupiter.api.Assumptions.assumeTrue;

public class HttpContentDecompressorTest {

    /**
     * Size of the plaintext hidden inside the compressed "bomb" bodies used below. All zeros, so it
     * compresses down to a few hundred bytes with every supported encoding.
     */
    private static final int BOMB_SIZE = 512 * 1024;

    /**
     * Decompression ceiling used by the bounded tests: deliberately 8x smaller than {@link #BOMB_SIZE}.
     */
    private static final int MAX_ALLOCATION = 64 * 1024;

    /**
     * Size of a body that stays below {@link #MAX_ALLOCATION} once decompressed.
     */
    private static final int SMALL_BODY_SIZE = 32 * 1024;

    static boolean isNotSupported() {
        return PlatformDependent.isOsx() && "aarch_64".equals(PlatformDependent.normalizedArch());
    }

    // See https://github.com/netty/netty/issues/8915.
    @Test
    public void testInvokeReadWhenNotProduceMessage() {
        final AtomicInteger readCalled = new AtomicInteger();
        EmbeddedChannel channel = new EmbeddedChannel(new ChannelOutboundHandlerAdapter() {
            @Override
            public void read(ChannelHandlerContext ctx) {
                readCalled.incrementAndGet();
                ctx.read();
            }
        }, new HttpContentDecompressor(), new ChannelInboundHandlerAdapter() {
            @Override
            public void channelRead(ChannelHandlerContext ctx, Object msg) {
                ctx.fireChannelRead(msg);
                ctx.read();
            }
        });

        channel.config().setAutoRead(false);

        readCalled.set(0);
        HttpResponse response = new DefaultHttpResponse(HttpVersion.HTTP_1_1, HttpResponseStatus.OK);
        response.headers().set(HttpHeaderNames.CONTENT_ENCODING, "gzip");
        response.headers().set(HttpHeaderNames.CONTENT_TYPE, "application/json;charset=UTF-8");
        response.headers().set(HttpHeaderNames.TRANSFER_ENCODING, HttpHeaderValues.CHUNKED);

        assertTrue(channel.writeInbound(response));

        // we triggered read explicitly
        assertEquals(1, readCalled.get());

        assertTrue(channel.readInbound() instanceof HttpResponse);

        assertFalse(channel.writeInbound(new DefaultHttpContent(Unpooled.EMPTY_BUFFER)));

        // read was triggered by the HttpContentDecompressor itself as it did not produce any message to the next
        // inbound handler.
        assertEquals(2, readCalled.get());
        assertFalse(channel.finishAndReleaseAll());
    }

    // See CVE-2026-42587.
    @Test
    public void testNegativeMaxAllocationIsRejected() {
        assertThrows(IllegalArgumentException.class, new Executable() {
            @Override
            public void execute() {
                new HttpContentDecompressor(-1);
            }
        });
        assertThrows(IllegalArgumentException.class, new Executable() {
            @Override
            public void execute() {
                new HttpContentDecompressor(true, -1);
            }
        });
    }

    // See CVE-2026-42587: a tiny 'gzip' body that expands to 512 KiB must be rejected once the configured
    // maxAllocation is exhausted, instead of being decompressed in full.
    @Test
    public void testGzipDecompressionBombIsBounded() {
        assertDecompressionBoundedByMaxAllocation(new HttpContentDecompressor(MAX_ALLOCATION),
                HttpHeaderValues.GZIP.toString(), zlibBomb(ZlibWrapper.GZIP));
    }

    // See CVE-2026-42587.
    @Test
    public void testXGzipDecompressionBombIsBounded() {
        assertDecompressionBoundedByMaxAllocation(new HttpContentDecompressor(MAX_ALLOCATION),
                HttpHeaderValues.X_GZIP.toString(), zlibBomb(ZlibWrapper.GZIP));
    }

    // See CVE-2026-42587.
    @Test
    public void testDeflateDecompressionBombIsBounded() {
        assertDecompressionBoundedByMaxAllocation(new HttpContentDecompressor(MAX_ALLOCATION),
                HttpHeaderValues.DEFLATE.toString(), zlibBomb(ZlibWrapper.ZLIB));
    }

    // See CVE-2026-42587: non-strict 'deflate' also accepts a raw deflate stream without zlib header.
    @Test
    public void testRawDeflateDecompressionBombIsBounded() {
        assertDecompressionBoundedByMaxAllocation(new HttpContentDecompressor(MAX_ALLOCATION),
                HttpHeaderValues.DEFLATE.toString(), zlibBomb(ZlibWrapper.NONE));
    }

    // See CVE-2026-42587.
    @Test
    public void testXDeflateDecompressionBombIsBounded() {
        assertDecompressionBoundedByMaxAllocation(new HttpContentDecompressor(MAX_ALLOCATION),
                HttpHeaderValues.X_DEFLATE.toString(), zlibBomb(ZlibWrapper.ZLIB));
    }

    // See CVE-2026-42587.
    @Test
    public void testStrictDeflateDecompressionBombIsBounded() {
        assertDecompressionBoundedByMaxAllocation(new HttpContentDecompressor(true, MAX_ALLOCATION),
                HttpHeaderValues.DEFLATE.toString(), zlibBomb(ZlibWrapper.ZLIB));
    }

    // See CVE-2026-42587.
    @DisabledIf(value = "isNotSupported", disabledReason = "Brotli is not supported on this platform")
    @Test
    public void testBrotliDecompressionBombIsBounded() throws Throwable {
        Brotli.ensureAvailability();
        assertDecompressionBoundedByMaxAllocation(new HttpContentDecompressor(MAX_ALLOCATION),
                HttpHeaderValues.BR.toString(), brotliCompress(new byte[BOMB_SIZE]));
    }

    // See CVE-2026-42587.
    @Test
    public void testSnappyDecompressionBombIsBounded() {
        assertDecompressionBoundedByMaxAllocation(new HttpContentDecompressor(MAX_ALLOCATION),
                HttpHeaderValues.SNAPPY.toString(), snappyCompress(new byte[BOMB_SIZE]));
    }

    // See CVE-2026-42587.
    @Test
    public void testZstdDecompressionBombIsBounded() {
        assumeTrue(Zstd.isAvailable(), "zstd is not available on this platform");
        assertDecompressionBoundedByMaxAllocation(new HttpContentDecompressor(MAX_ALLOCATION),
                HttpHeaderValues.ZSTD.toString(), zstdCompress(new byte[BOMB_SIZE]));
    }

    // See CVE-2026-42587: requests are decompressed by the very same handler, so the limit must apply to them too.
    @Test
    public void testGzipRequestDecompressionBombIsBounded() {
        EmbeddedChannel channel = new EmbeddedChannel(new HttpContentDecompressor(MAX_ALLOCATION));

        HttpRequest request = new DefaultHttpRequest(HttpVersion.HTTP_1_1, HttpMethod.POST, "/");
        request.headers().set(HttpHeaderNames.CONTENT_ENCODING, HttpHeaderValues.GZIP);
        request.headers().set(HttpHeaderNames.TRANSFER_ENCODING, HttpHeaderValues.CHUNKED);
        assertTrue(channel.writeInbound(request));
        assertTrue(channel.readInbound() instanceof HttpRequest);

        assertBombRejected(channel, HttpHeaderValues.GZIP.toString(), zlibBomb(ZlibWrapper.GZIP), Integer.MAX_VALUE);
    }

    // See CVE-2026-42587: the zlib decoders only bound the size of each decompression buffer. A bomb that is
    // delivered in many small chunks never fills a single buffer, so the limit must also be enforced on the
    // cumulative output of the message. The overflow must be reported once, not once per remaining chunk.
    @Test
    public void testChunkedGzipDecompressionBombIsBounded() {
        EmbeddedChannel channel = newDecompressorChannel(new HttpContentDecompressor(MAX_ALLOCATION),
                HttpHeaderValues.GZIP.toString());
        assertBombRejected(channel, HttpHeaderValues.GZIP.toString(), zlibBomb(ZlibWrapper.GZIP), 32);
    }

    // See testChunkedGzipDecompressionBombIsBounded().
    @Test
    public void testChunkedDeflateDecompressionBombIsBounded() {
        EmbeddedChannel channel = newDecompressorChannel(new HttpContentDecompressor(MAX_ALLOCATION),
                HttpHeaderValues.DEFLATE.toString());
        assertBombRejected(channel, HttpHeaderValues.DEFLATE.toString(), zlibBomb(ZlibWrapper.ZLIB), 32);
    }

    // See testChunkedGzipDecompressionBombIsBounded().
    @Test
    public void testChunkedSnappyDecompressionBombIsBounded() {
        EmbeddedChannel channel = newDecompressorChannel(new HttpContentDecompressor(MAX_ALLOCATION),
                HttpHeaderValues.SNAPPY.toString());
        assertBombRejected(channel, HttpHeaderValues.SNAPPY.toString(), snappyCompress(new byte[BOMB_SIZE]), 64);
    }

    // Controls for the tests above: with the default (unlimited) maxAllocation the very same bodies are fully
    // decompressed, which proves the bombs really do reach the vulnerable code path.
    @Test
    public void testGzipDecompressionIsUnlimitedByDefault() {
        assertFullyDecompressed(new HttpContentDecompressor(), HttpHeaderValues.GZIP.toString(),
                zlibBomb(ZlibWrapper.GZIP), BOMB_SIZE);
    }

    @Test
    public void testDeflateDecompressionIsUnlimitedByDefault() {
        assertFullyDecompressed(new HttpContentDecompressor(), HttpHeaderValues.DEFLATE.toString(),
                zlibBomb(ZlibWrapper.ZLIB), BOMB_SIZE);
        assertFullyDecompressed(new HttpContentDecompressor(true), HttpHeaderValues.DEFLATE.toString(),
                zlibBomb(ZlibWrapper.ZLIB), BOMB_SIZE);
    }

    @DisabledIf(value = "isNotSupported", disabledReason = "Brotli is not supported on this platform")
    @Test
    public void testBrotliDecompressionIsUnlimitedByDefault() throws Throwable {
        Brotli.ensureAvailability();
        assertFullyDecompressed(new HttpContentDecompressor(), HttpHeaderValues.BR.toString(),
                brotliCompress(new byte[BOMB_SIZE]), BOMB_SIZE);
    }

    @Test
    public void testSnappyDecompressionIsUnlimitedByDefault() {
        assertFullyDecompressed(new HttpContentDecompressor(), HttpHeaderValues.SNAPPY.toString(),
                snappyCompress(new byte[BOMB_SIZE]), BOMB_SIZE);
    }

    @Test
    public void testZstdDecompressionIsUnlimitedByDefault() {
        assumeTrue(Zstd.isAvailable(), "zstd is not available on this platform");
        assertFullyDecompressed(new HttpContentDecompressor(), HttpHeaderValues.ZSTD.toString(),
                zstdCompress(new byte[BOMB_SIZE]), BOMB_SIZE);
    }

    // See CVE-2026-42587: an explicit maxAllocation of 0 keeps the documented "no limit" meaning.
    @Test
    public void testZeroMaxAllocationIsUnlimited() {
        assertFullyDecompressed(new HttpContentDecompressor(0), HttpHeaderValues.GZIP.toString(),
                zlibBomb(ZlibWrapper.GZIP), BOMB_SIZE);
        assertFullyDecompressed(new HttpContentDecompressor(true, 0), HttpHeaderValues.DEFLATE.toString(),
                zlibBomb(ZlibWrapper.ZLIB), BOMB_SIZE);
        assertFullyDecompressed(new HttpContentDecompressor(0), HttpHeaderValues.SNAPPY.toString(),
                snappyCompress(new byte[BOMB_SIZE]), BOMB_SIZE);
    }

    // See CVE-2026-42587: bodies that stay below the configured maxAllocation are still decompressed in full.
    @Test
    public void testZlibBodyBelowMaxAllocationIsFullyDecompressed() {
        byte[] body = new byte[SMALL_BODY_SIZE];
        assertFullyDecompressed(new HttpContentDecompressor(MAX_ALLOCATION), HttpHeaderValues.GZIP.toString(),
                zlibCompress(ZlibWrapper.GZIP, body), SMALL_BODY_SIZE);
        assertFullyDecompressed(new HttpContentDecompressor(MAX_ALLOCATION), HttpHeaderValues.X_GZIP.toString(),
                zlibCompress(ZlibWrapper.GZIP, body), SMALL_BODY_SIZE);
        assertFullyDecompressed(new HttpContentDecompressor(MAX_ALLOCATION), HttpHeaderValues.DEFLATE.toString(),
                zlibCompress(ZlibWrapper.ZLIB, body), SMALL_BODY_SIZE);
        assertFullyDecompressed(new HttpContentDecompressor(MAX_ALLOCATION), HttpHeaderValues.X_DEFLATE.toString(),
                zlibCompress(ZlibWrapper.NONE, body), SMALL_BODY_SIZE);
        assertFullyDecompressed(new HttpContentDecompressor(true, MAX_ALLOCATION), HttpHeaderValues.DEFLATE.toString(),
                zlibCompress(ZlibWrapper.ZLIB, body), SMALL_BODY_SIZE);
    }

    // See testZlibBodyBelowMaxAllocationIsFullyDecompressed().
    @DisabledIf(value = "isNotSupported", disabledReason = "Brotli is not supported on this platform")
    @Test
    public void testBrotliBodyBelowMaxAllocationIsFullyDecompressed() throws Throwable {
        Brotli.ensureAvailability();
        assertFullyDecompressed(new HttpContentDecompressor(MAX_ALLOCATION), HttpHeaderValues.BR.toString(),
                brotliCompress(new byte[SMALL_BODY_SIZE]), SMALL_BODY_SIZE);
    }

    // See testZlibBodyBelowMaxAllocationIsFullyDecompressed().
    @Test
    public void testSnappyBodyBelowMaxAllocationIsFullyDecompressed() {
        assertFullyDecompressed(new HttpContentDecompressor(MAX_ALLOCATION), HttpHeaderValues.SNAPPY.toString(),
                snappyCompress(new byte[SMALL_BODY_SIZE]), SMALL_BODY_SIZE);
    }

    // See testZlibBodyBelowMaxAllocationIsFullyDecompressed().
    @Test
    public void testZstdBodyBelowMaxAllocationIsFullyDecompressed() {
        assumeTrue(Zstd.isAvailable(), "zstd is not available on this platform");
        assertFullyDecompressed(new HttpContentDecompressor(MAX_ALLOCATION), HttpHeaderValues.ZSTD.toString(),
                zstdCompress(new byte[SMALL_BODY_SIZE]), SMALL_BODY_SIZE);
    }

    // See CVE-2026-42587: once the limit was exceeded, the guard reports the overflow exactly once and then
    // silently releases every further decompressed buffer of the message.
    @Test
    public void testAllocationGuardReportsOverflowOnce() {
        final EmbeddedChannel channel = new EmbeddedChannel(new HttpDecompressionAllocationGuard(8));

        assertTrue(channel.writeInbound(Unpooled.wrappedBuffer(new byte[8])));
        ByteBuf atLimit = channel.readInbound();
        assertEquals(8, atLimit.readableBytes());
        atLimit.release();

        final ByteBuf overflow = Unpooled.buffer(1).writeByte(0);
        assertThrows(DecompressionException.class, new Executable() {
            @Override
            public void execute() {
                channel.writeInbound(overflow);
            }
        });
        assertEquals(0, overflow.refCnt());

        ByteBuf afterOverflow = Unpooled.buffer(1).writeByte(0);
        assertFalse(channel.writeInbound(afterOverflow));
        assertEquals(0, afterOverflow.refCnt());
        assertNull(channel.readInbound());
        assertFalse(channel.finish());
    }

    // See CVE-2026-42587: a maxAllocation of 0 turns the guard into a pass-through.
    @Test
    public void testAllocationGuardWithoutLimitPassesEverything() {
        EmbeddedChannel channel = new EmbeddedChannel(new HttpDecompressionAllocationGuard(0));
        for (int i = 0; i < 4; i++) {
            assertTrue(channel.writeInbound(Unpooled.wrappedBuffer(new byte[MAX_ALLOCATION])));
        }
        long total = 0;
        for (;;) {
            ByteBuf buf = channel.readInbound();
            if (buf == null) {
                break;
            }
            total += buf.readableBytes();
            buf.release();
        }
        assertEquals(4L * MAX_ALLOCATION, total);
        assertFalse(channel.finish());
    }

    private static void assertDecompressionBoundedByMaxAllocation(HttpContentDecompressor decompressor,
                                                                  String contentEncoding, byte[] compressedBody) {
        EmbeddedChannel channel = newDecompressorChannel(decompressor, contentEncoding);
        assertBombRejected(channel, contentEncoding, compressedBody, Integer.MAX_VALUE);
    }

    /**
     * Feeds {@code compressedBody} in chunks of at most {@code chunkSize} bytes (the last one being a
     * {@link LastHttpContent}) and asserts the decompression was rejected exactly once and never delivered
     * more than {@link #MAX_ALLOCATION} decompressed bytes.
     */
    private static void assertBombRejected(EmbeddedChannel channel, String contentEncoding,
                                           byte[] compressedBody, int chunkSize) {
        Throwable error = null;
        int failures = 0;
        long decompressed = 0;
        int offset = 0;
        do {
            int length = Math.min(chunkSize, compressedBody.length - offset);
            ByteBuf chunk = Unpooled.copiedBuffer(compressedBody, offset, length);
            offset += length;
            HttpContent content = offset < compressedBody.length ?
                    new DefaultHttpContent(chunk) : new DefaultLastHttpContent(chunk);
            try {
                channel.writeInbound(content);
            } catch (Throwable cause) {
                failures++;
                if (error == null) {
                    error = cause;
                }
            }
            decompressed += drainDecompressedBytes(channel);
        } while (offset < compressedBody.length);
        finishQuietly(channel);

        assertNotNull(error, "the decompression bomb was not rejected for Content-Encoding: " + contentEncoding);
        assertTrue(error instanceof DecompressionException,
                "unexpected failure for Content-Encoding: " + contentEncoding + ": " + error);
        assertTrue(error.getMessage() != null && error.getMessage().contains("maximum size"),
                "unexpected failure message for Content-Encoding: " + contentEncoding + ": " + error.getMessage());
        assertEquals(1, failures, "the overflow was reported more than once for Content-Encoding: " +
                contentEncoding);
        assertTrue(decompressed <= MAX_ALLOCATION,
                "decompressed " + decompressed + " bytes for Content-Encoding: " + contentEncoding +
                        ", which exceeds the configured limit of " + MAX_ALLOCATION + " bytes");
    }

    private static void assertFullyDecompressed(HttpContentDecompressor decompressor, String contentEncoding,
                                                byte[] compressedBody, int expectedSize) {
        EmbeddedChannel channel = newDecompressorChannel(decompressor, contentEncoding);
        assertTrue(channel.writeInbound(new DefaultLastHttpContent(Unpooled.wrappedBuffer(compressedBody))));

        long decompressed = drainDecompressedBytes(channel);
        assertFalse(channel.finishAndReleaseAll());
        assertEquals(expectedSize, decompressed, "unexpected size for Content-Encoding: " + contentEncoding);
    }

    private static EmbeddedChannel newDecompressorChannel(HttpContentDecompressor decompressor,
                                                          String contentEncoding) {
        EmbeddedChannel channel = new EmbeddedChannel(decompressor);
        HttpResponse response = new DefaultHttpResponse(HttpVersion.HTTP_1_1, HttpResponseStatus.OK);
        response.headers().set(HttpHeaderNames.CONTENT_ENCODING, contentEncoding);
        response.headers().set(HttpHeaderNames.TRANSFER_ENCODING, HttpHeaderValues.CHUNKED);
        assertTrue(channel.writeInbound(response));
        Object decoded = channel.readInbound();
        assertTrue(decoded instanceof HttpResponse);
        assertNull(((HttpResponse) decoded).headers().get(HttpHeaderNames.CONTENT_ENCODING),
                "Content-Encoding: " + contentEncoding + " was not handled by the decompressor");
        return channel;
    }

    private static long drainDecompressedBytes(EmbeddedChannel channel) {
        long total = 0;
        for (;;) {
            Object msg = channel.readInbound();
            if (msg == null) {
                break;
            }
            if (msg instanceof HttpContent) {
                total += ((HttpContent) msg).content().readableBytes();
            }
            ReferenceCountUtil.release(msg);
        }
        return total;
    }

    private static void finishQuietly(EmbeddedChannel channel) {
        try {
            channel.finishAndReleaseAll();
        } catch (Throwable ignore) {
            // The rejected decompression may still be pending on the channel; the caller asserts on
            // the failure it already captured.
        }
    }

    private static byte[] zlibBomb(ZlibWrapper wrapper) {
        return zlibCompress(wrapper, new byte[BOMB_SIZE]);
    }

    private static byte[] zlibCompress(ZlibWrapper wrapper, byte[] plaintext) {
        return compress(ZlibCodecFactory.newZlibEncoder(wrapper), plaintext);
    }

    private static byte[] snappyCompress(byte[] plaintext) {
        return compress(new SnappyFrameEncoder(), plaintext);
    }

    private static byte[] zstdCompress(byte[] plaintext) {
        return com.github.luben.zstd.Zstd.compress(plaintext);
    }

    private static byte[] brotliCompress(byte[] plaintext) throws IOException {
        ByteArrayOutputStream os = new ByteArrayOutputStream();
        BrotliOutputStream brotliOs = new BrotliOutputStream(os);
        try {
            brotliOs.write(plaintext);
            brotliOs.flush();
        } finally {
            brotliOs.close();
        }
        return os.toByteArray();
    }

    private static byte[] compress(ChannelHandler encoder, byte[] plaintext) {
        EmbeddedChannel channel = new EmbeddedChannel(encoder);
        ByteBuf compressed = Unpooled.buffer();
        try {
            channel.writeOutbound(Unpooled.wrappedBuffer(plaintext));
            channel.finish();
            for (;;) {
                ByteBuf buf = channel.readOutbound();
                if (buf == null) {
                    break;
                }
                compressed.writeBytes(buf);
                buf.release();
            }
            byte[] result = new byte[compressed.readableBytes()];
            compressed.readBytes(result);
            return result;
        } finally {
            compressed.release();
            channel.finishAndReleaseAll();
        }
    }
}

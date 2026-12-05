using System;
using System.Collections.Generic;
using System.IO;
using System.Linq;
using System.Net;
using System.Net.Http;
using System.Text;
using System.Threading;
using System.Threading.Tasks;
using TqkLibrary.TlsClient.Http2;
using TqkLibrary.TlsClient.Http2.Enums;
using TqkLibrary.TlsClient.Http2.Hpack;
using TqkLibrary.TlsClient.Http2.Models;
using Xunit;

namespace TqkLibrary.TlsClient.Tests
{
    public class Http2ConnectionTests
    {
        private static byte[] Frame(byte type, byte flags, int streamId, byte[] payload)
        {
            var f = new byte[9 + payload.Length];
            f[0] = (byte)(payload.Length >> 16); f[1] = (byte)(payload.Length >> 8); f[2] = (byte)payload.Length;
            f[3] = type; f[4] = flags;
            f[5] = (byte)(streamId >> 24); f[6] = (byte)(streamId >> 16); f[7] = (byte)(streamId >> 8); f[8] = (byte)streamId;
            Buffer.BlockCopy(payload, 0, f, 9, payload.Length);
            return f;
        }

        // A minimal server response: empty SETTINGS, HEADERS(:status 200), DATA("hi", END_STREAM).
        private static byte[] ServerResponse()
        {
            using var ms = new MemoryStream();
            Write(ms, Frame(0x4, 0x0, 0, Array.Empty<byte>()));
            Write(ms, Frame(0x1, 0x4, 1, new byte[] { 0x88 }));               // :status 200 (static index 8)
            Write(ms, Frame(0x0, 0x1, 1, Encoding.ASCII.GetBytes("hi")));
            return ms.ToArray();
            static void Write(Stream s, byte[] b) => s.Write(b, 0, b.Length);
        }

        /// <summary>
        /// Cancelling one request while its HEADERS write is stuck (send buffer full) must not leave the write lock
        /// held forever: the half-written connection is faulted, so the request returns promptly and the
        /// connection is no longer offered to other streams.
        /// </summary>
        [Fact]
        public async Task CancelDuringStuckWrite_FaultsConnection_AndReturnsPromptly()
        {
            var srv = new GatedWriteStream();
            var conn = new Http2Connection(srv, Http2FingerprintConfig.Chrome());
            using var req = new HttpRequestMessage(HttpMethod.Get, "https://example.com/p");
            using var cts = new CancellationTokenSource();

            Task<HttpResponseMessage> send = conn.SendAsync(req, cts.Token);
            await srv.WriteStarted.Task.WaitAsync(TimeSpan.FromSeconds(10));
            cts.Cancel(); // the gate never opens: only faulting the connection can end the write

            Task done = await Task.WhenAny(send, Task.Delay(TimeSpan.FromSeconds(5)));
            Assert.Same(send, done);
            await Assert.ThrowsAnyAsync<OperationCanceledException>(() => send);
            Assert.False(conn.IsUsable);
            conn.Dispose();
        }

        /// <summary>Reads block until disposed; the first write blocks until <see cref="OpenGate"/>.</summary>
        private sealed class GatedWriteStream : Stream
        {
            private readonly TaskCompletionSource _gate = new(TaskCreationOptions.RunContinuationsAsynchronously);
            private readonly TaskCompletionSource _closed = new(TaskCreationOptions.RunContinuationsAsynchronously);
            public TaskCompletionSource WriteStarted { get; } = new(TaskCreationOptions.RunContinuationsAsynchronously);
            public bool WriteCancelled { get; private set; }

            public void OpenGate() => _gate.TrySetResult();

            public override async Task WriteAsync(byte[] buffer, int offset, int count, CancellationToken cancellationToken)
            {
                WriteStarted.TrySetResult();
                try { await _gate.Task.WaitAsync(cancellationToken); }
                catch (OperationCanceledException) { WriteCancelled = true; throw; }
            }

            public override async ValueTask<int> ReadAsync(Memory<byte> buffer, CancellationToken cancellationToken = default)
            {
                await _closed.Task.WaitAsync(cancellationToken);
                return 0;
            }

            public override Task<int> ReadAsync(byte[] buffer, int offset, int count, CancellationToken cancellationToken)
                => ReadAsync(buffer.AsMemory(offset, count), cancellationToken).AsTask();
            public override int Read(byte[] buffer, int offset, int count) => throw new NotSupportedException();
            public override void Write(byte[] buffer, int offset, int count) => throw new NotSupportedException();
            public override void Flush() { }
            public override Task FlushAsync(CancellationToken cancellationToken) => Task.CompletedTask;
            public override bool CanRead => true;
            public override bool CanWrite => true;
            public override bool CanSeek => false;
            public override long Length => throw new NotSupportedException();
            public override long Position { get => throw new NotSupportedException(); set => throw new NotSupportedException(); }
            public override long Seek(long offset, SeekOrigin origin) => throw new NotSupportedException();
            public override void SetLength(long value) => throw new NotSupportedException();

            protected override void Dispose(bool disposing)
            {
                _closed.TrySetResult();
                base.Dispose(disposing);
            }
        }

        /// <summary>
        /// A profile that doesn't advertise SETTINGS_HEADER_TABLE_SIZE leaves the protocol default 4096 (RFC 9113
        /// 6.5.2), so a server HPACK table size update above it is a decoding error.
        /// </summary>
        [Fact]
        public async Task NoHeaderTableSizeSetting_UsesProtocolDefault4096()
        {
            var srv = new ProgrammableDuplexStream();
            srv.Feed(Frame(0x4, 0x0, 0, Array.Empty<byte>()));
            srv.Feed(Frame(0x1, 0x5, 1, new byte[] { 0x3f, 0xe2, 0x1f, 0x88 })); // size update 4097, :status 200
            var config = new Http2FingerprintConfig
            {
                Settings = new List<Http2Setting> { new(Http2SettingId.EnablePush, 0) },
            };
            var conn = new Http2Connection(srv, config);
            using var req = new HttpRequestMessage(HttpMethod.Get, "https://example.com/p");

            Exception? ex = await Record.ExceptionAsync(() => conn.SendAsync(req, CancellationToken.None)).WaitAsync(TimeSpan.FromSeconds(10));
            Assert.IsAssignableFrom<IOException>(ex);
            conn.Dispose();
        }

        /// <summary>
        /// Disposing the connection while a request's write is pending (request token not cancelled) must surface as
        /// an IOException: an OperationCanceledException would make HttpClient/retry treat it as a timeout.
        /// </summary>
        [Fact]
        public async Task DisposeDuringWrite_WithoutRequestCancel_ThrowsIOException()
        {
            var srv = new GatedWriteStream();
            var conn = new Http2Connection(srv, Http2FingerprintConfig.Chrome());
            using var req = new HttpRequestMessage(HttpMethod.Get, "https://example.com/p");

            Task<HttpResponseMessage> send = conn.SendAsync(req, CancellationToken.None);
            await srv.WriteStarted.Task.WaitAsync(TimeSpan.FromSeconds(10));
            conn.Dispose();

            Exception? ex = await Record.ExceptionAsync(() => send).WaitAsync(TimeSpan.FromSeconds(10));
            Assert.IsAssignableFrom<IOException>(ex);
        }

        /// <summary>
        /// A body chunk already debited from the send windows but abandoned while waiting for the write lock (request
        /// cancelled) was never sent, so the connection window must be credited back or it leaks for good.
        /// </summary>
        [Fact]
        public async Task CancelWhileWaitingWriteLock_RefundsConnectionSendWindow()
        {
            var srv = new ProgrammableDuplexStream();
            srv.Feed(Frame(0x4, 0x0, 0, new byte[] { 0, 4, 0, 0, 0, 0 })); // INITIAL_WINDOW_SIZE 0: body waits
            var conn = new Http2Connection(srv, Http2FingerprintConfig.Chrome());
            using var post = new HttpRequestMessage(HttpMethod.Post, "https://example.com/p") { Content = new ByteArrayContent(new byte[100]) };
            using var cts = new CancellationTokenSource();

            Task<HttpResponseMessage> sendA = conn.SendAsync(post, cts.Token);
            await WaitUntilAsync(() => ParseFrames(srv.WrittenSnapshot(), 24).Any(f => f.Type == 0x4 && (f.Flags & 1) != 0));

            // Stall the next write (request B's HEADERS) so it holds the write lock.
            var gate = new TaskCompletionSource(TaskCreationOptions.RunContinuationsAsynchronously);
            var stalled = new TaskCompletionSource(TaskCreationOptions.RunContinuationsAsynchronously);
            srv.BeforeWriteAsync = () => { stalled.TrySetResult(); return gate.Task; };
            using var get = new HttpRequestMessage(HttpMethod.Get, "https://example.com/q");
            Task<HttpResponseMessage> sendB = conn.SendAsync(get, CancellationToken.None);
            await stalled.Task.WaitAsync(TimeSpan.FromSeconds(10));

            srv.Feed(Frame(0x8, 0x0, 1, new byte[] { 0, 0, 0, 100 })); // stream 1 window +100: A debits a chunk
            await Task.Delay(300); // A is now waiting for the write lock with the chunk debited
            cts.Cancel();
            await Task.Delay(100);
            srv.BeforeWriteAsync = null;
            gate.TrySetResult();

            await Assert.ThrowsAnyAsync<OperationCanceledException>(() => sendA).WaitAsync(TimeSpan.FromSeconds(10));
            var field = typeof(Http2Connection).GetField("_connSendWindow", System.Reflection.BindingFlags.NonPublic | System.Reflection.BindingFlags.Instance)!;
            Assert.Equal(65535L, (long)field.GetValue(conn)!);
            conn.Dispose();
            _ = sendB.ContinueWith(t => t.Exception, TaskScheduler.Default);
        }

        private static async Task WaitUntilAsync(Func<bool> condition)
        {
            var deadline = DateTime.UtcNow.AddSeconds(10);
            while (!condition())
            {
                if (DateTime.UtcNow > deadline) throw new TimeoutException();
                await Task.Delay(10);
            }
        }

        /// <summary>Out-of-range server SETTINGS (RFC 9113 6.5.2) must fault the connection, not hang a body upload.</summary>
        [Theory]
        [InlineData(5, 0u)]           // MAX_FRAME_SIZE 0: chunk size would always be 0
        [InlineData(5, 16777216u)]    // MAX_FRAME_SIZE above 2^24-1
        [InlineData(4, 0x80000000u)]  // INITIAL_WINDOW_SIZE above 2^31-1
        public async Task InvalidServerSettings_FaultConnection(ushort id, uint value)
        {
            var srv = new ProgrammableDuplexStream();
            byte[] setting = { (byte)(id >> 8), (byte)id, (byte)(value >> 24), (byte)(value >> 16), (byte)(value >> 8), (byte)value };
            srv.Feed(Frame(0x4, 0x0, 0, setting));
            var conn = new Http2Connection(srv, Http2FingerprintConfig.Chrome());
            using var req = new HttpRequestMessage(HttpMethod.Post, "https://example.com/p")
            {
                Content = new ByteArrayContent(new byte[100]),
            };

            Task<HttpResponseMessage> send = conn.SendAsync(req, CancellationToken.None);
            Task done = await Task.WhenAny(send, Task.Delay(TimeSpan.FromSeconds(10)));

            Assert.Same(send, done);
            await Assert.ThrowsAnyAsync<IOException>(() => send);
        }

        /// <summary>A CONTINUATION flood (header block without END_HEADERS growing forever) must fault the connection.</summary>
        [Fact]
        public async Task ContinuationFlood_FaultsInsteadOfBufferingForever()
        {
            var srv = new ProgrammableDuplexStream();
            srv.Feed(Frame(0x4, 0x0, 0, Array.Empty<byte>()));
            srv.Feed(Frame(0x1, 0x0, 1, new byte[] { 0x88 })); // HEADERS without END_HEADERS
            byte[] chunk = new byte[16384];
            for (int i = 0; i * chunk.Length <= Http2Connection.MaxHeaderBlockSize; i++)
                srv.Feed(Frame(0x9, 0x0, 1, chunk));
            var conn = new Http2Connection(srv, Http2FingerprintConfig.Chrome());
            using var req = new HttpRequestMessage(HttpMethod.Get, "https://example.com/p");

            Task<HttpResponseMessage> send = conn.SendAsync(req, CancellationToken.None);
            Task done = await Task.WhenAny(send, Task.Delay(TimeSpan.FromSeconds(10)));

            Assert.Same(send, done);
            await Assert.ThrowsAnyAsync<IOException>(() => send);
        }

        /// <summary>A CloseWhenIdle connection (reuse off) must close itself once the response body is disposed.</summary>
        [Fact]
        public async Task CloseWhenIdle_DisposesConnectionAfterResponseConsumed()
        {
            var srv = new ProgrammableDuplexStream(); // never hits EOF, so only CloseWhenIdle can close it
            srv.Feed(ServerResponse());
            var conn = new Http2Connection(srv, Http2FingerprintConfig.Chrome()) { CloseWhenIdle = true };
            using var req = new HttpRequestMessage(HttpMethod.Get, "https://example.com/p");

            using (var res = await conn.SendAsync(req, CancellationToken.None))
            {
                Assert.Equal("hi", await res.Content.ReadAsStringAsync());
            }

            Assert.False(conn.IsUsable);
        }

        [Fact]
        public async Task EmitsChromeFingerprint_AndParsesResponse()
        {
            var dup = new DuplexTestStream(ServerResponse());
            var conn = new Http2Connection(dup, Http2FingerprintConfig.Chrome());
            using var req = new HttpRequestMessage(HttpMethod.Get, "https://example.com/p");

            using var res = await conn.SendAsync(req, CancellationToken.None);

            Assert.Equal(HttpStatusCode.OK, res.StatusCode);
            Assert.Equal(HttpVersion.Version20, res.Version);
            Assert.Equal("hi", await res.Content.ReadAsStringAsync());

            byte[] sent = dup.Written.ToArray();
            Assert.Equal("PRI * HTTP/2.0\r\n\r\nSM\r\n\r\n", Encoding.ASCII.GetString(sent, 0, 24));

            List<(byte Type, byte Flags, int StreamId, byte[] Payload)> frames = ParseFrames(sent, 24);

            // Client SETTINGS (flags 0) must match the Chrome akamai settings, in order.
            var settings = frames.First(f => f.Type == 0x4 && f.Flags == 0);
            Assert.Equal("1:65536,2:0,4:6291456,6:262144", FormatSettings(settings.Payload));

            // Connection WINDOW_UPDATE of Chrome's 15663105.
            var windowUpdate = frames.First(f => f.Type == 0x8);
            Assert.Equal(0, windowUpdate.StreamId);
            Assert.Equal(15663105u, BeUInt32(windowUpdate.Payload, 0));

            // HEADERS on stream 1, END_HEADERS|END_STREAM, with Chrome pseudo-header order m,a,s,p.
            var headers = frames.First(f => f.Type == 0x1);
            Assert.Equal(1, headers.StreamId);
            Assert.Equal(0x5, headers.Flags);
            var decoded = new HpackDecoder().Decode(headers.Payload);
            Assert.Equal(new[] { ":method", ":authority", ":scheme", ":path" }, decoded.Take(4).Select(h => h.Key).ToArray());
            Assert.Equal("GET", decoded[0].Value);
            Assert.Equal("example.com", decoded[1].Value);
            Assert.Equal("https", decoded[2].Value);
            Assert.Equal("/p", decoded[3].Value);
        }

        [Fact]
        public async Task EarlyHints103_IsSkipped_AndFinalHeadersReturned()
        {
            using var ms = new MemoryStream();
            void W(byte[] b) => ms.Write(b, 0, b.Length);
            W(Frame(0x4, 0x0, 0, Array.Empty<byte>()));
            // :status 103 as a literal without indexing, indexed name (static index 8).
            W(Frame(0x1, 0x4, 1, new byte[] { 0x08, 0x03, (byte)'1', (byte)'0', (byte)'3' }));
            W(Frame(0x1, 0x4, 1, new byte[] { 0x88 }));                       // :status 200
            W(Frame(0x0, 0x1, 1, Encoding.ASCII.GetBytes("hi")));
            var conn = new Http2Connection(new DuplexTestStream(ms.ToArray()), Http2FingerprintConfig.Chrome());
            using var req = new HttpRequestMessage(HttpMethod.Get, "https://example.com/p");

            using var res = await conn.SendAsync(req, CancellationToken.None);

            Assert.Equal(HttpStatusCode.OK, res.StatusCode);
            Assert.Equal("hi", await res.Content.ReadAsStringAsync());
        }

        private static List<(byte Type, byte Flags, int StreamId, byte[] Payload)> ParseFrames(byte[] buffer, int offset)
        {
            var frames = new List<(byte, byte, int, byte[])>();
            int pos = offset;
            while (pos + 9 <= buffer.Length)
            {
                int length = (buffer[pos] << 16) | (buffer[pos + 1] << 8) | buffer[pos + 2];
                byte type = buffer[pos + 3];
                byte flags = buffer[pos + 4];
                int streamId = ((buffer[pos + 5] & 0x7f) << 24) | (buffer[pos + 6] << 16) | (buffer[pos + 7] << 8) | buffer[pos + 8];
                pos += 9;
                if (pos + length > buffer.Length) break;
                byte[] payload = buffer.AsSpan(pos, length).ToArray();
                pos += length;
                frames.Add((type, flags, streamId, payload));
            }
            return frames;
        }

        private static string FormatSettings(byte[] payload)
        {
            var parts = new List<string>();
            for (int i = 0; i + 6 <= payload.Length; i += 6)
            {
                int id = (payload[i] << 8) | payload[i + 1];
                uint value = BeUInt32(payload, i + 2);
                parts.Add($"{id}:{value}");
            }
            return string.Join(",", parts);
        }

        private static uint BeUInt32(byte[] b, int o)
            => ((uint)b[o] << 24) | ((uint)b[o + 1] << 16) | ((uint)b[o + 2] << 8) | b[o + 3];
    }
}

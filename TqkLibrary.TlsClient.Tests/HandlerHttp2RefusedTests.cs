using System.Net;
using System.Net.Http;
using System.Net.Security;
using System.Net.Sockets;
using System.Security.Authentication;
using System.Security.Cryptography.X509Certificates;
using System.Text;
using TqkLibrary.TlsClient.Profiles;
using Xunit;

namespace TqkLibrary.TlsClient.Tests
{
    /// <summary>
    /// A stream the server refused (RST_STREAM REFUSED_STREAM, or above the GOAWAY last-stream-id) was not
    /// processed (RFC 9113 §8.7), so it is retried whatever the method; other resets must not replay a POST.
    /// </summary>
    public class HandlerHttp2RefusedTests
    {
        [Theory]
        [InlineData("rst-refused", true, 2)]
        [InlineData("goaway", true, 2)]
        [InlineData("rst-internal", false, 1)]
        public async Task RefusedStream_IsRetriedEvenForPost(string mode, bool succeeds, int expectedHeaders)
        {
            using var server = new RefusingH2Server(mode);
            TlsProfile profile = TlsProfile.Chrome();
            profile.Alpn = new List<string> { "h2" };
            using var handler = new TlsImpersonateHandler(profile) { InsecureSkipVerify = true };
            using var invoker = new HttpMessageInvoker(handler);
            using var req = new HttpRequestMessage(HttpMethod.Post, $"https://localhost:{server.Port}/order")
            {
                Content = new StringContent("{\"order\":1}", Encoding.UTF8, "application/json"),
            };

            if (succeeds)
            {
                using HttpResponseMessage resp = await invoker.SendAsync(req, CancellationToken.None);
                Assert.Equal(HttpStatusCode.OK, resp.StatusCode);
            }
            else
            {
                await Assert.ThrowsAnyAsync<IOException>(() => invoker.SendAsync(req, CancellationToken.None));
            }

            Assert.Equal(expectedHeaders, server.HeadersReceived);
        }

        /// <summary>Minimal h2 server: refuses the very first request stream (per mode), answers 200 to the rest.</summary>
        private sealed class RefusingH2Server : IDisposable
        {
            private readonly TcpListener _listener = new(IPAddress.Loopback, 0);
            private readonly X509Certificate2 _cert = TestCertificates.CreateLocalhost();
            private readonly string _mode;
            private int _headers;

            public int Port => ((IPEndPoint)_listener.LocalEndpoint).Port;
            public int HeadersReceived => Volatile.Read(ref _headers);

            public RefusingH2Server(string mode)
            {
                _mode = mode;
                _listener.Start();
                _ = AcceptLoopAsync();
            }

            private async Task AcceptLoopAsync()
            {
                while (true)
                {
                    TcpClient tcp;
                    try { tcp = await _listener.AcceptTcpClientAsync(); }
                    catch { return; }
                    _ = HandleAsync(tcp);
                }
            }

            private async Task HandleAsync(TcpClient tcp)
            {
                using (tcp)
                using (var ssl = new SslStream(tcp.GetStream()))
                {
                    try
                    {
                        await ssl.AuthenticateAsServerAsync(new SslServerAuthenticationOptions
                        {
                            ServerCertificate = _cert,
                            EnabledSslProtocols = SslProtocols.Tls12 | SslProtocols.Tls13,
                            ApplicationProtocols = new List<SslApplicationProtocol> { SslApplicationProtocol.Http2 },
                        });
                        await ReadExactAsync(ssl, 24); // preface
                        await WriteFrameAsync(ssl, 0x4, 0x0, 0, Array.Empty<byte>()); // server SETTINGS
                        while (true)
                        {
                            byte[] head = await ReadExactAsync(ssl, 9);
                            int len = (head[0] << 16) | (head[1] << 8) | head[2];
                            byte type = head[3];
                            byte flags = head[4];
                            int sid = ((head[5] & 0x7f) << 24) | (head[6] << 16) | (head[7] << 8) | head[8];
                            await ReadExactAsync(ssl, len);

                            if (type == 0x4 && (flags & 0x1) == 0)
                                await WriteFrameAsync(ssl, 0x4, 0x1, 0, Array.Empty<byte>()); // SETTINGS ACK
                            if (type != 0x1) continue;

                            if (Interlocked.Increment(ref _headers) == 1)
                            {
                                switch (_mode)
                                {
                                    case "rst-refused":
                                        await WriteFrameAsync(ssl, 0x3, 0x0, sid, new byte[] { 0, 0, 0, 0x7 });
                                        break;
                                    case "rst-internal":
                                        await WriteFrameAsync(ssl, 0x3, 0x0, sid, new byte[] { 0, 0, 0, 0x2 });
                                        break;
                                    case "goaway": // last-stream-id 0: nothing was processed
                                        await WriteFrameAsync(ssl, 0x7, 0x0, 0, new byte[] { 0, 0, 0, 0, 0, 0, 0, 0 });
                                        break;
                                }
                                continue;
                            }
                            // :status 200 (static index 8), END_HEADERS | END_STREAM
                            await WriteFrameAsync(ssl, 0x1, 0x5, sid, new byte[] { 0x88 });
                        }
                    }
                    catch { /* client went away */ }
                }
            }

            private static async Task<byte[]> ReadExactAsync(Stream s, int count)
            {
                var buf = new byte[count];
                int got = 0;
                while (got < count)
                {
                    int n = await s.ReadAsync(buf, got, count - got);
                    if (n == 0) throw new EndOfStreamException();
                    got += n;
                }
                return buf;
            }

            private static async Task WriteFrameAsync(Stream s, byte type, byte flags, int sid, byte[] payload)
            {
                var f = new byte[9 + payload.Length];
                f[0] = (byte)(payload.Length >> 16); f[1] = (byte)(payload.Length >> 8); f[2] = (byte)payload.Length;
                f[3] = type; f[4] = flags;
                f[5] = (byte)(sid >> 24); f[6] = (byte)(sid >> 16); f[7] = (byte)(sid >> 8); f[8] = (byte)sid;
                Buffer.BlockCopy(payload, 0, f, 9, payload.Length);
                await s.WriteAsync(f, 0, f.Length);
                await s.FlushAsync();
            }

            public void Dispose()
            {
                _listener.Stop();
                _cert.Dispose();
            }
        }
    }
}

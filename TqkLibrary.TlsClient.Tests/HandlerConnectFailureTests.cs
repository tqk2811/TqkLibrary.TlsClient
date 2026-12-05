using System.Net;
using System.Net.Http;
using System.Net.Sockets;
using System.Runtime.CompilerServices;
using System.Text;
using TqkLibrary.TlsClient.Profiles;
using Xunit;

namespace TqkLibrary.TlsClient.Tests
{
    /// <summary>
    /// <see cref="TlsImpersonateHandler"/> against a server that answers the ClientHello with garbage and closes,
    /// so every TLS handshake fails.
    /// </summary>
    public class HandlerConnectFailureTests
    {
        /// <summary>
        /// A failed handshake must release the native connection and the bridge GCHandle. The handle is a strong
        /// root to the bridge, which references the transport stream: while it leaks, the stream stays reachable.
        /// </summary>
        [Fact]
        public async Task HandshakeFailure_ReleasesBridgeAndTransport()
        {
            using var server = new GarbageServer();
            var transports = new List<WeakReference>();

            await SendFailingRequestAsync(server.Port, transports);

            Assert.NotEmpty(transports);
            for (int i = 0; i < 3; i++)
            {
                GC.Collect();
                GC.WaitForPendingFinalizers();
            }
            Assert.All(transports, w => Assert.False(w.IsAlive, "transport still rooted (bridge GCHandle leaked)"));
        }

        /// <summary>The private retry marker must not escape: the caller sees the original handshake error.</summary>
        [Fact]
        public async Task HandshakeFailure_LastAttemptSurfacesOriginalException()
        {
            using var server = new GarbageServer();
            using var handler = new TlsImpersonateHandler(Http11Profile()) { InsecureSkipVerify = true };
            using var invoker = new HttpMessageInvoker(handler);
            using var req = new HttpRequestMessage(HttpMethod.Get, $"https://localhost:{server.Port}/x");

            IOException ex = await Assert.ThrowsAnyAsync<IOException>(() => invoker.SendAsync(req, CancellationToken.None));

            Assert.NotEqual("ConnectionNotEstablishedException", ex.GetType().Name);
            Assert.Contains("handshake", ex.Message, StringComparison.OrdinalIgnoreCase);
            Assert.Equal(3, server.Connections);
        }

        /// <summary>
        /// A TCP connect failure (SocketException, not an IOException) sent no byte, so it must be retried like a
        /// failed handshake, and the last attempt must surface the original SocketException.
        /// </summary>
        [Fact]
        public async Task TcpConnectFailure_IsRetried_AndSurfacesSocketException()
        {
            int calls = 0;
            using var handler = new TlsImpersonateHandler(Http11Profile())
            {
                TransportFactory = (ep, ct) =>
                {
                    Interlocked.Increment(ref calls);
                    throw new SocketException((int)SocketError.ConnectionRefused);
                },
            };
            using var invoker = new HttpMessageInvoker(handler);
            using var req = new HttpRequestMessage(HttpMethod.Get, "https://localhost:1/x");

            await Assert.ThrowsAsync<SocketException>(() => invoker.SendAsync(req, CancellationToken.None));
            Assert.Equal(3, Volatile.Read(ref calls));
        }

        [MethodImpl(MethodImplOptions.NoInlining)]
        private static async Task SendFailingRequestAsync(int port, List<WeakReference> transports)
        {
            using var handler = new TlsImpersonateHandler(Http11Profile())
            {
                InsecureSkipVerify = true,
                TransportFactory = async (ep, ct) =>
                {
                    var tcp = new TcpClient();
                    await tcp.ConnectAsync(IPAddress.Loopback, ep.Port, ct);
                    Stream s = new NetworkStream(tcp.Client, ownsSocket: true);
                    lock (transports) transports.Add(new WeakReference(s));
                    return s;
                },
            };
            using var invoker = new HttpMessageInvoker(handler);
            using var req = new HttpRequestMessage(HttpMethod.Get, $"https://localhost:{port}/x");
            await Assert.ThrowsAnyAsync<Exception>(() => invoker.SendAsync(req, CancellationToken.None));
        }

        private static TlsProfile Http11Profile()
        {
            TlsProfile profile = TlsProfile.Chrome();
            profile.Alpn = new List<string> { "http/1.1" };
            return profile;
        }

        private sealed class GarbageServer : IDisposable
        {
            private readonly TcpListener _listener = new(IPAddress.Loopback, 0);
            private int _connections;

            public int Port => ((IPEndPoint)_listener.LocalEndpoint).Port;
            public int Connections => Volatile.Read(ref _connections);

            public GarbageServer()
            {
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
                    Interlocked.Increment(ref _connections);
                    _ = Task.Run(async () =>
                    {
                        using (tcp)
                        {
                            try
                            {
                                NetworkStream ns = tcp.GetStream();
                                var buf = new byte[4096];
                                await ns.ReadAsync(buf, 0, buf.Length); // the ClientHello
                                byte[] junk = Encoding.ASCII.GetBytes("HTTP/1.1 400 Bad Request\r\n\r\n");
                                await ns.WriteAsync(junk, 0, junk.Length);
                            }
                            catch { /* client went away */ }
                        }
                    });
                }
            }

            public void Dispose() => _listener.Stop();
        }
    }
}

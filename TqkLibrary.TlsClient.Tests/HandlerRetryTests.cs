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
    /// Retry policy of <see cref="TlsImpersonateHandler"/> against a local TLS server that reads the request and
    /// then drops the connection without answering (the request reached the server, the response never came).
    /// </summary>
    public class HandlerRetryTests
    {
        [Theory]
        [InlineData("POST", 1)]  // not idempotent: must not be replayed (could duplicate an order/payment)
        [InlineData("PATCH", 1)]
        [InlineData("GET", 3)]   // idempotent: replay is allowed (MaxConnectAttempts)
        public async Task RequestSentThenConnectionDropped_RetriesOnlyIdempotentMethods(string method, int expectedRequests)
        {
            using var server = new DroppingTlsServer();
            TlsProfile profile = TlsProfile.Chrome();
            profile.Alpn = new List<string> { "http/1.1" };
            using var handler = new TlsImpersonateHandler(profile) { InsecureSkipVerify = true };
            using var client = new HttpClient(handler);
            using var req = new HttpRequestMessage(new HttpMethod(method), $"https://localhost:{server.Port}/x")
            {
                Content = method == "GET" ? null : new StringContent("{\"order\":1}", Encoding.UTF8, "application/json"),
            };

            await Assert.ThrowsAnyAsync<Exception>(() => client.SendAsync(req));

            Assert.Equal(expectedRequests, server.RequestsReceived);
        }

        /// <summary>
        /// A pooled keep-alive connection the server closed while idle fails before any response byte arrives:
        /// the request was not processed, so even a POST is replayed on a fresh connection (like SocketsHttpHandler).
        /// </summary>
        [Fact]
        public async Task PostOnReusedConnectionClosedWhileIdle_IsRetriedOnFreshConnection()
        {
            using var server = new CloseAfterResponseTlsServer();
            TlsProfile profile = TlsProfile.Chrome();
            profile.Alpn = new List<string> { "http/1.1" };
            using var handler = new TlsImpersonateHandler(profile) { InsecureSkipVerify = true };
            using var client = new HttpClient(handler);

            using (HttpResponseMessage first = await client.PostAsync($"https://localhost:{server.Port}/a", new StringContent("1")))
                Assert.Equal("ok", await first.Content.ReadAsStringAsync()); // drained -> connection pooled
            Assert.True(await server.FirstConnectionClosed.Task.WaitAsync(TimeSpan.FromSeconds(10)));
            await Task.Delay(200); // let the close reach the client

            using HttpResponseMessage second = await client.PostAsync($"https://localhost:{server.Port}/b", new StringContent("2"));

            Assert.Equal("ok", await second.Content.ReadAsStringAsync());
            Assert.Equal(2, server.RequestsReceived);
            Assert.Equal(2, handler.ConnectionsCreated);
        }

        /// <summary>Answers one request per connection (keep-alive, no "Connection: close"), then closes it.</summary>
        private sealed class CloseAfterResponseTlsServer : IDisposable
        {
            private readonly TcpListener _listener = new(IPAddress.Loopback, 0);
            private readonly X509Certificate2 _cert = TestCertificates.CreateLocalhost();
            private int _requests;

            public int Port => ((IPEndPoint)_listener.LocalEndpoint).Port;
            public int RequestsReceived => Volatile.Read(ref _requests);
            public TaskCompletionSource<bool> FirstConnectionClosed { get; } = new(TaskCreationOptions.RunContinuationsAsynchronously);

            public CloseAfterResponseTlsServer()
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
                    _ = HandleAsync(tcp);
                }
            }

            private async Task HandleAsync(TcpClient tcp)
            {
                try
                {
                    using (tcp)
                    using (var ssl = new SslStream(tcp.GetStream()))
                    {
                        await ssl.AuthenticateAsServerAsync(new SslServerAuthenticationOptions
                        {
                            ServerCertificate = _cert,
                            EnabledSslProtocols = SslProtocols.Tls12 | SslProtocols.Tls13,
                            ApplicationProtocols = new List<SslApplicationProtocol> { SslApplicationProtocol.Http11 },
                        });
                        var buf = new byte[8192];
                        var sb = new StringBuilder();
                        int headEnd;
                        while ((headEnd = sb.ToString().IndexOf("\r\n\r\n", StringComparison.Ordinal)) < 0)
                        {
                            int n = await ssl.ReadAsync(buf, 0, buf.Length);
                            if (n == 0) return;
                            sb.Append(Encoding.ASCII.GetString(buf, 0, n));
                        }
                        string head = sb.ToString(0, headEnd);
                        int cl = 0;
                        foreach (string line in head.Split("\r\n"))
                            if (line.StartsWith("Content-Length:", StringComparison.OrdinalIgnoreCase))
                                cl = int.Parse(line.Substring(15).Trim());
                        while (sb.Length - headEnd - 4 < cl)
                        {
                            int n = await ssl.ReadAsync(buf, 0, buf.Length);
                            if (n == 0) return;
                            sb.Append(Encoding.ASCII.GetString(buf, 0, n));
                        }
                        Interlocked.Increment(ref _requests);
                        byte[] resp = Encoding.ASCII.GetBytes("HTTP/1.1 200 OK\r\nContent-Length: 2\r\n\r\nok");
                        await ssl.WriteAsync(resp, 0, resp.Length);
                        await ssl.FlushAsync();
                        await Task.Delay(100);
                    }
                }
                catch { /* client went away */ }
                finally { FirstConnectionClosed.TrySetResult(true); }
            }

            public void Dispose()
            {
                _listener.Stop();
                _cert.Dispose();
            }
        }

        private sealed class DroppingTlsServer : IDisposable
        {
            private readonly TcpListener _listener = new(IPAddress.Loopback, 0);
            private readonly X509Certificate2 _cert = TestCertificates.CreateLocalhost();
            private readonly CancellationTokenSource _cts = new();
            private int _requests;

            public int Port => ((IPEndPoint)_listener.LocalEndpoint).Port;
            public int RequestsReceived => Volatile.Read(ref _requests);

            public DroppingTlsServer()
            {
                _listener.Start();
                _ = AcceptLoopAsync();
            }

            private async Task AcceptLoopAsync()
            {
                while (!_cts.IsCancellationRequested)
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
                            ApplicationProtocols = new List<SslApplicationProtocol> { SslApplicationProtocol.Http11 },
                        });
                        // Read up to the end of the request head, count it, then drop the connection.
                        var buf = new byte[8192];
                        var sb = new StringBuilder();
                        while (sb.ToString().IndexOf("\r\n\r\n", StringComparison.Ordinal) < 0)
                        {
                            int n = await ssl.ReadAsync(buf, 0, buf.Length);
                            if (n == 0) return;
                            sb.Append(Encoding.ASCII.GetString(buf, 0, n));
                        }
                        Interlocked.Increment(ref _requests);
                    }
                    catch { /* client went away */ }
                }
            }

            public void Dispose()
            {
                _cts.Cancel();
                _listener.Stop();
                _cert.Dispose();
            }
        }
    }
}

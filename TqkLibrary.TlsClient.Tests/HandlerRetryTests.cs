using System.Net;
using System.Net.Http;
using System.Net.Security;
using System.Net.Sockets;
using System.Security.Authentication;
using System.Security.Cryptography;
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

        private sealed class DroppingTlsServer : IDisposable
        {
            private readonly TcpListener _listener = new(IPAddress.Loopback, 0);
            private readonly X509Certificate2 _cert = CreateCert();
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

            private static X509Certificate2 CreateCert()
            {
                using var rsa = RSA.Create(2048);
                var req = new CertificateRequest("CN=localhost", rsa, HashAlgorithmName.SHA256, RSASignaturePadding.Pkcs1);
                using X509Certificate2 cert = req.CreateSelfSigned(DateTimeOffset.UtcNow.AddDays(-1), DateTimeOffset.UtcNow.AddDays(1));
                return new X509Certificate2(cert.Export(X509ContentType.Pfx));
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

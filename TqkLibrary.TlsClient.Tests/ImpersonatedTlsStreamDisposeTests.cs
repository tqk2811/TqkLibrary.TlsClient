using System.Net;
using System.Net.Security;
using System.Net.Sockets;
using System.Security.Authentication;
using System.Security.Cryptography;
using System.Security.Cryptography.X509Certificates;
using TqkLibrary.TlsClient.Native;
using TqkLibrary.TlsClient.Native.Models;
using Xunit;

namespace TqkLibrary.TlsClient.Tests
{
    public class ImpersonatedTlsStreamDisposeTests
    {
        /// <summary>
        /// Dispose while another thread is blocked inside native TlsRead must not free the bridge GCHandle:
        /// once the read unblocks (here with a garbage record, so the codec answers with an alert through the
        /// write callback) every transport callback must still find a live bridge.
        /// </summary>
        [Fact]
        public async Task Dispose_WhileNativeReadInFlight_DoesNotFreeBridgeUnderIt()
        {
            using X509Certificate2 cert = TestCertificates.CreateLocalhost();
            var listener = new TcpListener(IPAddress.Loopback, 0);
            listener.Start();
            int port = ((IPEndPoint)listener.LocalEndpoint).Port;
            var serverDone = new TaskCompletionSource<bool>(TaskCreationOptions.RunContinuationsAsynchronously);
            Task server = Task.Run(async () =>
            {
                using TcpClient tcp = await listener.AcceptTcpClientAsync();
                using var ssl = new SslStream(tcp.GetStream());
                await ssl.AuthenticateAsServerAsync(new SslServerAuthenticationOptions
                {
                    ServerCertificate = cert,
                    EnabledSslProtocols = SslProtocols.Tls12 | SslProtocols.Tls13,
                });
                await serverDone.Task; // keep the connection open, send nothing
            });

            using var tcpClient = new TcpClient();
            await tcpClient.ConnectAsync(IPAddress.Loopback, port);
            var gate = new GateStream(tcpClient.GetStream());
            var tls = new ImpersonatedTlsStream(gate, ownsInner: true);
            await tls.AuthenticateAsClientAsync(new TlsCodecOptions
            {
                ServerName = "localhost",
                Profile = "chrome",
                Alpn = new[] { "http/1.1" },
                InsecureSkipVerify = true,
            });

            int deadBefore = Volatile.Read(ref TransportBridge.DeadContextCallbacks);
            gate.Arm();
            Task<int> read = Task.Run(() => tls.Read(new byte[1024], 0, 1024));
            Assert.True(gate.Blocked.Wait(TimeSpan.FromSeconds(10)), "native read did not reach the transport");

            tls.Dispose();
            gate.Release(); // unblock the read with a garbage record -> the codec writes an alert

            await Assert.ThrowsAnyAsync<Exception>(() => read);
            Assert.Equal(deadBefore, Volatile.Read(ref TransportBridge.DeadContextCallbacks));
            Assert.True(gate.WritesAfterRelease > 0, "the codec should have written an alert through the bridge");

            serverDone.TrySetResult(true);
            listener.Stop();
            try { await server; } catch { /* connection torn down */ }
        }

        /// <summary>Passes through to the socket until armed; then the next Read blocks (ignoring Dispose) and
        /// returns a garbage TLS application-data record when released.</summary>
        private sealed class GateStream : Stream
        {
            private readonly Stream _inner;
            private readonly ManualResetEventSlim _release = new(false);
            private volatile bool _armed;
            private volatile bool _released;
            private int _writesAfterRelease;

            public GateStream(Stream inner) => _inner = inner;

            public ManualResetEventSlim Blocked { get; } = new(false);
            public int WritesAfterRelease => Volatile.Read(ref _writesAfterRelease);

            public void Arm() => _armed = true;

            public void Release()
            {
                _released = true;
                _release.Set();
            }

            public override int Read(byte[] buffer, int offset, int count) => Read(buffer.AsSpan(offset, count));

            public override int Read(Span<byte> buffer)
            {
                if (!_armed) return _inner.Read(buffer);
                _armed = false;
                Blocked.Set();
                _release.Wait();
                byte[] record = new byte[5 + 32];
                record[0] = 0x17; record[1] = 0x03; record[2] = 0x03; record[3] = 0x00; record[4] = 32;
                for (int i = 5; i < record.Length; i++) record[i] = 0xAB;
                int n = Math.Min(buffer.Length, record.Length);
                record.AsSpan(0, n).CopyTo(buffer);
                return n;
            }

            public override void Write(byte[] buffer, int offset, int count) => Write(buffer.AsSpan(offset, count));

            public override void Write(ReadOnlySpan<byte> buffer)
            {
                if (_released) { Interlocked.Increment(ref _writesAfterRelease); return; }
                try { _inner.Write(buffer); } catch { /* socket may be gone */ }
            }

            public override void Flush() { }
            public override bool CanRead => true;
            public override bool CanWrite => true;
            public override bool CanSeek => false;
            public override long Length => throw new NotSupportedException();
            public override long Position { get => throw new NotSupportedException(); set => throw new NotSupportedException(); }
            public override long Seek(long offset, SeekOrigin origin) => throw new NotSupportedException();
            public override void SetLength(long value) => throw new NotSupportedException();
            protected override void Dispose(bool disposing) { /* deliberately does not unblock a pending Read */ }
        }
    }

    internal static class TestCertificates
    {
        public static X509Certificate2 CreateLocalhost()
        {
            using var rsa = RSA.Create(2048);
            var req = new CertificateRequest("CN=localhost", rsa, HashAlgorithmName.SHA256, RSASignaturePadding.Pkcs1);
            using X509Certificate2 cert = req.CreateSelfSigned(DateTimeOffset.UtcNow.AddDays(-1), DateTimeOffset.UtcNow.AddDays(1));
            return new X509Certificate2(cert.Export(X509ContentType.Pfx));
        }
    }
}

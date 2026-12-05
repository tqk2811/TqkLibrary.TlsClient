using System;
using System.Collections.Generic;
using System.IO;
using System.Net.Security;
using System.Runtime.InteropServices;
using System.Security.Authentication;
using System.Security.Cryptography.X509Certificates;
using System.Text;
using System.Text.Json;
using System.Text.Json.Serialization;
using System.Threading;
using System.Threading.Tasks;
using TqkLibrary.TlsClient.Native.Helpers;
using TqkLibrary.TlsClient.Native.Models;

namespace TqkLibrary.TlsClient.Native
{
    /// <summary>
    /// A TLS stream that impersonates a browser fingerprint, modeled after <see cref="System.Net.Security.SslStream"/>:
    /// wrap a raw (unencrypted) inner <see cref="Stream"/>, call <see cref="AuthenticateAsClientAsync"/>,
    /// and from then on this stream carries plaintext. The TLS record layer / ClientHello shaping is
    /// performed by the native uTLS codec; this class only marshals plaintext and the inner ciphertext stream.
    /// </summary>
    public sealed unsafe class ImpersonatedTlsStream : Stream
    {
        private static readonly JsonSerializerOptions JsonOpts = new()
        {
            PropertyNamingPolicy = JsonNamingPolicy.CamelCase,
            DefaultIgnoreCondition = JsonIgnoreCondition.WhenWritingNull,
        };

        private readonly Stream _inner;
        private readonly bool _ownsInner;
        private TransportBridge? _bridge;
        private long _id;
        private bool _authenticated;
        private string _alpn = string.Empty;

        // Native calls in flight (handshake/read/write, possibly on several threads: an HTTP/2 read loop runs
        // beside frame writes). Dispose must not TlsClose/free the bridge GCHandle while one is still inside
        // native code, or its transport callbacks would dereference a freed handle; the last call to leave
        // performs the deferred release instead.
        private readonly object _opLock = new();
        private int _activeOps;
        private bool _disposed;
        private bool _released;

        /// <param name="inner">Raw, unencrypted transport stream (e.g. <c>TcpClient.GetStream()</c> or <c>IConnectSource.GetStreamAsync()</c>).</param>
        /// <param name="ownsInner">
        /// If true, disposing this stream disposes <paramref name="inner"/>. Even when false, <paramref name="inner"/>
        /// IS disposed when an async operation is cancelled or this stream is disposed while a native
        /// handshake/read/write is still running: the native call cannot be interrupted, so disposing the
        /// transport is the only way to make its blocked Read/Write fault and return. A custom
        /// <paramref name="inner"/> whose Dispose does not unblock a pending Read/Write keeps the native call from
        /// returning, and the native connection and its bridge GCHandle then leak.
        /// </param>
        public ImpersonatedTlsStream(Stream inner, bool ownsInner = false)
        {
            _inner = inner ?? throw new ArgumentNullException(nameof(inner));
            _ownsInner = ownsInner;
        }

        /// <summary>The ALPN protocol negotiated during the handshake (e.g. "h2" or "http/1.1").</summary>
        public string NegotiatedAlpn => _alpn;

        public bool IsAuthenticated => _authenticated;

        /// <summary>The server certificate chain (leaf first), available after authentication.</summary>
        public X509Certificate2[]? PeerCertificates { get; private set; }

        /// <summary>
        /// Optional certificate validation callback (same shape as <see cref="SslStream"/>'s). When set, it
        /// decides whether to accept the server certificate (the chain is built with AIA + the OS trust store).
        /// When null, default validation runs unless <see cref="TlsCodecOptions.InsecureSkipVerify"/> is set.
        /// </summary>
        public RemoteCertificateValidationCallback? CertificateValidationCallback { get; set; }

        /// <summary>Run the impersonated TLS handshake. Blocks on transport I/O, so it runs on a thread-pool thread.</summary>
        public Task AuthenticateAsClientAsync(TlsCodecOptions options, CancellationToken cancellationToken = default)
            => CancellableOp.RunAsync(() => { AuthenticateAsClient(options); return 0; }, AbortTransport, cancellationToken);

        // Native read/write/handshake block on transport I/O inside a thread-pool thread; they can't be
        // interrupted directly. On cancellation we dispose the transport, which makes the blocked call fault
        // and unwind. The request's connection is then dead (expected for a cancelled/timed-out request).
        private void AbortTransport()
        {
            try { _inner.Dispose(); } catch { /* unblocks any in-flight native read/write */ }
        }

        public void AuthenticateAsClient(TlsCodecOptions options)
        {
            if (options is null) throw new ArgumentNullException(nameof(options));
            if (_authenticated) throw new InvalidOperationException("Already authenticated.");

            EnterNative();
            try { Handshake(options); }
            finally { ExitNative(); }
        }

        private void Handshake(TlsCodecOptions options)
        {
            _bridge = new TransportBridge(_inner, _ownsInner);

            string json = JsonSerializer.Serialize(options, JsonOpts);
            byte[] jsonUtf8 = Encoding.UTF8.GetBytes(json);
            Array.Resize(ref jsonUtf8, jsonUtf8.Length + 1); // NUL-terminate for the C string

            fixed (byte* pJson = jsonUtf8)
            {
                _id = NativeMethods.TlsNew(
                    pJson,
                    TransportBridge.ReadPtr,
                    TransportBridge.WritePtr,
                    TransportBridge.ClosePtr,
                    _bridge.Context);
            }
            if (_id <= 0)
                throw new IOException("Native TlsNew failed (invalid options?).");

            byte* err = NativeMethods.TlsHandshake(_id);
            if (err != null)
            {
                string msg = Marshal.PtrToStringUTF8((IntPtr)err) ?? "unknown error";
                NativeMethods.TlsFreeString(err);
                throw new IOException("TLS handshake failed: " + msg);
            }

            byte* alpn = NativeMethods.TlsGetAlpn(_id);
            if (alpn != null)
            {
                _alpn = Marshal.PtrToStringUTF8((IntPtr)alpn) ?? string.Empty;
                NativeMethods.TlsFreeString(alpn);
            }

            PeerCertificates = FetchPeerCertificates();
            if (!options.InsecureSkipVerify)
                ValidateServerCertificate(options.ServerName ?? string.Empty);

            _authenticated = true;
        }

        private X509Certificate2[] FetchPeerCertificates()
        {
            byte* p = NativeMethods.TlsGetPeerCertificates(_id);
            if (p == null) return Array.Empty<X509Certificate2>();
            string base64;
            try { base64 = Marshal.PtrToStringUTF8((IntPtr)p) ?? string.Empty; }
            finally { NativeMethods.TlsFreeString(p); }
            if (base64.Length == 0) return Array.Empty<X509Certificate2>();

            byte[] blob = Convert.FromBase64String(base64);
            var certs = new List<X509Certificate2>();
            int o = 0;
            while (o + 4 <= blob.Length)
            {
                int len = (blob[o] << 24) | (blob[o + 1] << 16) | (blob[o + 2] << 8) | blob[o + 3];
                o += 4;
                if (len < 0 || o + len > blob.Length) break;
                certs.Add(new X509Certificate2(blob.AsSpan(o, len).ToArray()));
                o += len;
            }
            return certs.ToArray();
        }

        private void ValidateServerCertificate(string host)
        {
            if (PeerCertificates is null || PeerCertificates.Length == 0)
                throw new AuthenticationException("The server presented no certificate.");

            X509Certificate2 leaf = PeerCertificates[0];
            using var chain = new X509Chain();
            chain.ChainPolicy.RevocationMode = X509RevocationMode.NoCheck;
            for (int i = 1; i < PeerCertificates.Length; i++)
                chain.ChainPolicy.ExtraStore.Add(PeerCertificates[i]);

            bool chainOk = chain.Build(leaf);   // builds against the OS trust store, chasing AIA intermediates
            bool nameOk = HostnameVerifier.Matches(leaf, host);

            SslPolicyErrors errors = SslPolicyErrors.None;
            if (!chainOk) errors |= SslPolicyErrors.RemoteCertificateChainErrors;
            if (!nameOk) errors |= SslPolicyErrors.RemoteCertificateNameMismatch;

            RemoteCertificateValidationCallback? callback = CertificateValidationCallback;
            if (callback != null)
            {
                if (!callback(this, leaf, chain, errors))
                    throw new AuthenticationException("The certificate validation callback rejected the server certificate.");
            }
            else if (errors != SslPolicyErrors.None)
            {
                throw new AuthenticationException($"Server certificate validation failed: {errors}.");
            }
        }

        private void EnsureAuth()
        {
            if (!_authenticated) throw new InvalidOperationException("Stream is not authenticated. Call AuthenticateAsClient first.");
        }

        public override int Read(byte[] buffer, int offset, int count)
            => Read(buffer.AsSpan(offset, count));

        public override int Read(Span<byte> buffer)
        {
            EnsureAuth();
            if (buffer.IsEmpty) return 0;
            EnterNative();
            try
            {
                fixed (byte* p = buffer)
                {
                    int n = NativeMethods.TlsRead(_id, p, buffer.Length);
                    if (n < 0) throw new IOException("Native TlsRead failed.");
                    return n; // 0 == EOF
                }
            }
            finally { ExitNative(); }
        }

        public override void Write(byte[] buffer, int offset, int count)
            => Write(buffer.AsSpan(offset, count));

        public override void Write(ReadOnlySpan<byte> buffer)
        {
            EnsureAuth();
            if (buffer.IsEmpty) return;
            EnterNative();
            try
            {
                fixed (byte* p = buffer)
                {
                    int total = 0;
                    while (total < buffer.Length)
                    {
                        int n = NativeMethods.TlsWrite(_id, p + total, buffer.Length - total);
                        if (n <= 0) throw new IOException("Native TlsWrite failed.");
                        total += n;
                    }
                }
            }
            finally { ExitNative(); }
        }

        private void EnterNative()
        {
            lock (_opLock)
            {
                if (_disposed) throw new ObjectDisposedException(nameof(ImpersonatedTlsStream));
                _activeOps++;
            }
        }

        private void ExitNative()
        {
            bool release;
            lock (_opLock)
            {
                _activeOps--;
                release = _disposed && _activeOps == 0 && !_released;
                if (release) _released = true;
            }
            if (release) ReleaseNative();
        }

        public override Task<int> ReadAsync(byte[] buffer, int offset, int count, CancellationToken cancellationToken)
            => CancellableOp.RunAsync(() => Read(buffer, offset, count), AbortTransport, cancellationToken);

        public override ValueTask<int> ReadAsync(Memory<byte> buffer, CancellationToken cancellationToken = default)
            => new(CancellableOp.RunAsync(() => Read(buffer.Span), AbortTransport, cancellationToken));

        public override Task WriteAsync(byte[] buffer, int offset, int count, CancellationToken cancellationToken)
            => CancellableOp.RunAsync(() => { Write(buffer, offset, count); return 0; }, AbortTransport, cancellationToken);

        public override ValueTask WriteAsync(ReadOnlyMemory<byte> buffer, CancellationToken cancellationToken = default)
            => new(CancellableOp.RunAsync(() => { Write(buffer.Span); return 0; }, AbortTransport, cancellationToken));

        public override void Flush() => _inner.Flush();

        public override Task FlushAsync(CancellationToken cancellationToken) => _inner.FlushAsync(cancellationToken);

        public override bool CanRead => true;
        public override bool CanWrite => true;
        public override bool CanSeek => false;
        public override long Length => throw new NotSupportedException();
        public override long Position { get => throw new NotSupportedException(); set => throw new NotSupportedException(); }
        public override long Seek(long offset, SeekOrigin origin) => throw new NotSupportedException();
        public override void SetLength(long value) => throw new NotSupportedException();

        /// <summary>
        /// Closes the native TLS connection. If a native call is still running on another thread, the inner
        /// stream is disposed (even when not owned, see the constructor) to unblock it, and the native release is
        /// deferred until that call returns; an inner stream whose Dispose does not unblock it leaks the native
        /// connection.
        /// </summary>
        protected override void Dispose(bool disposing)
        {
            bool releaseNow;
            lock (_opLock)
            {
                if (_disposed) return;
                _disposed = true;
                releaseNow = _activeOps == 0;
                if (releaseNow) _released = true;
            }
            if (releaseNow)
            {
                ReleaseNative();
            }
            else
            {
                // A native call is still running on another thread: abort the transport so it unwinds; the
                // last one to leave (ExitNative) then closes the native connection and frees the bridge.
                AbortTransport();
            }
            base.Dispose(disposing);
        }

        private void ReleaseNative()
        {
            if (_id > 0)
            {
                NativeMethods.TlsClose(_id); // closes the native conn; CloseCb disposes inner if owned
                _id = 0;
            }
            else if (_ownsInner)
            {
                // Handshake never ran, so CloseCb won't fire — dispose the inner stream ourselves.
                try { _inner.Dispose(); } catch { /* best effort */ }
            }
            _bridge?.Dispose();
            _bridge = null;
            if (PeerCertificates != null)
            {
                foreach (X509Certificate2 c in PeerCertificates) c.Dispose();
                PeerCertificates = null;
            }
        }
    }
}

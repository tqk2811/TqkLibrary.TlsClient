using System;
using System.IO;
using System.Threading;
using System.Threading.Tasks;

namespace TqkLibrary.TlsClient.Http1
{
    /// <summary>
    /// Read-only response body stream that applies HTTP/1.1 framing on top of a raw stream:
    /// Content-Length, Transfer-Encoding: chunked, or read-until-close. It first drains any bytes
    /// that were already buffered past the header block, then continues from the underlying stream.
    /// Disposing it disposes <c>owner</c> (the TLS connection + transport).
    /// </summary>
    internal sealed class Http1ContentStream : Stream
    {
        private byte[]? _prefix;
        private int _prefixPos;
        private readonly Stream _inner;
        private readonly IDisposable? _owner;
        private readonly bool _keepAlive;
        private readonly Action<bool>? _onDisposed;
        private bool _disposed;

        private readonly bool _chunked;
        private readonly bool _hasLength;
        private long _remaining;       // Content-Length bytes left, or -1 for until-close

        // chunked state
        private bool _chunkedDone;
        private long _chunkRemaining;
        private bool _sawAnyChunk;

        /// <param name="prefix">Bytes already read past the header block (drained before reading from <paramref name="inner"/>).</param>
        /// <param name="inner">The underlying (plaintext) stream the body continues from.</param>
        /// <param name="chunked">Whether the body is Transfer-Encoding: chunked.</param>
        /// <param name="contentLength">The Content-Length, or null when chunked / read-until-close.</param>
        /// <param name="owner">Disposed on dispose when <paramref name="onDisposed"/> is null (the TLS connection + transport).</param>
        /// <param name="keepAlive">Whether the connection could be reused once the body is fully drained.</param>
        /// <param name="onDisposed">
        /// When set, invoked on dispose with whether the connection is reusable (keep-alive AND fully drained),
        /// instead of disposing <paramref name="owner"/> directly. When null, <paramref name="owner"/> is disposed.
        /// </param>
        public Http1ContentStream(byte[] prefix, Stream inner, bool chunked, long? contentLength, IDisposable? owner,
            bool keepAlive = false, Action<bool>? onDisposed = null)
        {
            _prefix = prefix.Length > 0 ? prefix : null;
            _inner = inner;
            _owner = owner;
            _keepAlive = keepAlive;
            _onDisposed = onDisposed;
            _chunked = chunked;
            if (chunked)
            {
                _hasLength = false;
                _remaining = 0;
            }
            else if (contentLength.HasValue)
            {
                _hasLength = true;
                _remaining = contentLength.Value;
            }
            else
            {
                _hasLength = false;
                _remaining = -1; // until close
            }
        }

        // One implementation for both paths: with async=false every await completes synchronously (no Task.Run
        // and no thread blocked behind a cancellation token that can't interrupt it); with async=true the inner
        // stream's ReadAsync gets the caller's token, so a cancel/timeout interrupts a pending body read.
        private async ValueTask<int> ReadRawAsync(Memory<byte> buffer, bool async, CancellationToken ct)
        {
            if (buffer.Length == 0) return 0;
            if (_prefix != null)
            {
                int n = Math.Min(buffer.Length, _prefix.Length - _prefixPos);
                _prefix.AsSpan(_prefixPos, n).CopyTo(buffer.Span);
                _prefixPos += n;
                if (_prefixPos >= _prefix.Length) _prefix = null;
                return n;
            }
            return async
                ? await _inner.ReadAsync(buffer, ct).ConfigureAwait(false)
                : _inner.Read(buffer.Span);
        }

        private async ValueTask<int> ReadRawByteAsync(bool async, CancellationToken ct)
        {
            if (_prefix == null)
            {
                // Read ahead a small block instead of one byte per inner read; bytes past the body end stay in
                // _prefix and are handed to the next keep-alive response by TakeUnconsumedPrefix.
                byte[] block = new byte[256];
                int n = async
                    ? await _inner.ReadAsync(block.AsMemory(), ct).ConfigureAwait(false)
                    : _inner.Read(block, 0, block.Length);
                if (n <= 0) return -1;
                _prefix = n == block.Length ? block : block[..n];
                _prefixPos = 0;
            }
            byte b = _prefix[_prefixPos++];
            if (_prefixPos >= _prefix.Length) _prefix = null;
            return b;
        }

        public override int Read(byte[] buffer, int offset, int count)
        {
            if (buffer is null) throw new ArgumentNullException(nameof(buffer));
            if ((uint)offset > (uint)buffer.Length || (uint)count > (uint)(buffer.Length - offset))
                throw new ArgumentOutOfRangeException();
            ValueTask<int> t = ReadCoreAsync(buffer.AsMemory(offset, count), async: false, CancellationToken.None);
            return t.IsCompletedSuccessfully ? t.Result : t.AsTask().GetAwaiter().GetResult();
        }

        public override Task<int> ReadAsync(byte[] buffer, int offset, int count, CancellationToken cancellationToken)
        {
            if (buffer is null) throw new ArgumentNullException(nameof(buffer));
            if ((uint)offset > (uint)buffer.Length || (uint)count > (uint)(buffer.Length - offset))
                throw new ArgumentOutOfRangeException();
            return ReadCoreAsync(buffer.AsMemory(offset, count), async: true, cancellationToken).AsTask();
        }

        public override ValueTask<int> ReadAsync(Memory<byte> buffer, CancellationToken cancellationToken = default)
            => ReadCoreAsync(buffer, async: true, cancellationToken);

        private async ValueTask<int> ReadCoreAsync(Memory<byte> buffer, bool async, CancellationToken ct)
        {
            ct.ThrowIfCancellationRequested();
            if (_chunked) return await ReadChunkedAsync(buffer, async, ct).ConfigureAwait(false);
            if (_hasLength)
            {
                if (_remaining <= 0 || buffer.Length == 0) return 0;
                int toRead = (int)Math.Min(buffer.Length, _remaining);
                int n = await ReadRawAsync(buffer.Slice(0, toRead), async, ct).ConfigureAwait(false);
                if (n <= 0) throw new IOException($"Connection closed with {_remaining} bytes of the response body (Content-Length) unread.");
                _remaining -= n;
                return n;
            }
            return await ReadRawAsync(buffer, async, ct).ConfigureAwait(false); // until close
        }

        private async ValueTask<int> ReadChunkedAsync(Memory<byte> buffer, bool async, CancellationToken ct)
        {
            if (_chunkedDone || buffer.Length == 0) return 0;
            while (_chunkRemaining == 0)
            {
                if (_sawAnyChunk) await ReadLineRawAsync(async, ct).ConfigureAwait(false); // CRLF after previous chunk data
                long size = ParseChunkSize(await ReadLineRawAsync(async, ct).ConfigureAwait(false));
                _sawAnyChunk = true;
                if (size == 0)
                {
                    while ((await ReadLineRawAsync(async, ct).ConfigureAwait(false)).Length > 0) { /* skip trailers */ }
                    _chunkedDone = true;
                    return 0;
                }
                _chunkRemaining = size;
            }
            int toRead = (int)Math.Min(buffer.Length, _chunkRemaining);
            int read = await ReadRawAsync(buffer.Slice(0, toRead), async, ct).ConfigureAwait(false);
            // EOF inside a chunk is a truncated body: report it (and never mark the body drained/reusable).
            if (read <= 0) throw new IOException("Connection closed in the middle of a chunked response body.");
            _chunkRemaining -= read;
            return read;
        }

        private static long ParseChunkSize(string line)
        {
            int semi = line.IndexOf(';');
            if (semi >= 0) line = line.Substring(0, semi);
            line = line.Trim();
            try
            {
                long size = Convert.ToInt64(line, 16);
                if (size < 0) throw new IOException("Invalid chunk size: " + line);
                return size;
            }
            catch (Exception ex) when (ex is FormatException || ex is ArgumentException || ex is OverflowException)
            {
                throw new IOException("Invalid chunk size: " + line, ex);
            }
        }

        private async ValueTask<string> ReadLineRawAsync(bool async, CancellationToken ct)
        {
            var sb = new System.Text.StringBuilder();
            while (true)
            {
                int b = await ReadRawByteAsync(async, ct).ConfigureAwait(false);
                if (b < 0) throw new IOException("Connection closed in the middle of a chunked response body.");
                if (b == '\n') break;
                if (b != '\r') sb.Append((char)b);
                if (sb.Length > 8192) throw new IOException("Chunk-size or trailer line too long.");
            }
            return sb.ToString();
        }

        public override bool CanRead => true;
        public override bool CanWrite => false;
        public override bool CanSeek => false;
        public override void Flush() { }
        public override long Length => throw new NotSupportedException();
        public override long Position { get => throw new NotSupportedException(); set => throw new NotSupportedException(); }
        public override long Seek(long offset, SeekOrigin origin) => throw new NotSupportedException();
        public override void SetLength(long value) => throw new NotSupportedException();
        public override void Write(byte[] buffer, int offset, int count) => throw new NotSupportedException();

        /// <summary>True once the body has been fully consumed (so the connection's read position is at the next response).</summary>
        private bool Drained => _chunked ? _chunkedDone : (_hasLength ? _remaining <= 0 : false);

        /// <summary>
        /// Returns and clears any bytes that were buffered past this body (the start of the next pipelined/keep-alive
        /// response that the header read over-read). The owning connection seeds these for its next request.
        /// </summary>
        public byte[] TakeUnconsumedPrefix()
        {
            if (_prefix == null || _prefixPos >= _prefix.Length) return Array.Empty<byte>();
            byte[] rest = _prefix[_prefixPos..];
            _prefix = null;
            return rest;
        }

        protected override void Dispose(bool disposing)
        {
            if (disposing && !_disposed)
            {
                _disposed = true;
                if (_onDisposed != null)
                {
                    try { _onDisposed(_keepAlive && Drained); } catch { /* best effort */ }
                }
                else
                {
                    try { _owner?.Dispose(); } catch { /* best effort */ }
                }
            }
            base.Dispose(disposing);
        }
    }
}

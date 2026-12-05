using System;
using System.IO;
using System.Text;
using System.Threading;
using System.Threading.Tasks;
using TqkLibrary.TlsClient.Http1;
using Xunit;

namespace TqkLibrary.TlsClient.Tests
{
    public class Http1ContentStreamTests
    {
        // Tiny copy buffer to force many small Read() calls (exercises framing state machine).
        private static string ReadAll(Stream s)
        {
            using var ms = new MemoryStream();
            s.CopyTo(ms, bufferSize: 4);
            return Encoding.ASCII.GetString(ms.ToArray());
        }

        [Fact]
        public void ContentLength_ReadsExactBytes()
        {
            var inner = new MemoryStream(Encoding.ASCII.GetBytes("HELLOWORLD"));
            var s = new Http1ContentStream(Array.Empty<byte>(), inner, chunked: false, contentLength: 5, owner: null);
            Assert.Equal("HELLO", ReadAll(s));
        }

        [Fact]
        public void Prefix_DrainedBeforeInner()
        {
            var prefix = Encoding.ASCII.GetBytes("ABC");
            var inner = new MemoryStream(Encoding.ASCII.GetBytes("DEFGH"));
            var s = new Http1ContentStream(prefix, inner, chunked: false, contentLength: 5, owner: null);
            Assert.Equal("ABCDE", ReadAll(s));
        }

        [Fact]
        public void Chunked_DecodesMultipleChunks()
        {
            const string data = "4\r\nWiki\r\n5\r\npedia\r\n0\r\n\r\n";
            var s = new Http1ContentStream(Array.Empty<byte>(), new MemoryStream(Encoding.ASCII.GetBytes(data)),
                chunked: true, contentLength: null, owner: null);
            Assert.Equal("Wikipedia", ReadAll(s));
        }

        [Fact]
        public void Chunked_WithPrefixSpanningHeaderAndData()
        {
            // The chunk-size line is split across the prefix and the inner stream.
            var prefix = Encoding.ASCII.GetBytes("3\r\nfo");
            var inner = new MemoryStream(Encoding.ASCII.GetBytes("o\r\n0\r\n\r\n"));
            var s = new Http1ContentStream(prefix, inner, chunked: true, contentLength: null, owner: null);
            Assert.Equal("foo", ReadAll(s));
        }

        [Fact]
        public void UntilClose_ReadsEverything()
        {
            const string data = "until-eof-body";
            var s = new Http1ContentStream(Array.Empty<byte>(), new MemoryStream(Encoding.ASCII.GetBytes(data)),
                chunked: false, contentLength: null, owner: null);
            Assert.Equal(data, ReadAll(s));
        }

        [Fact]
        public void Dispose_DisposesOwner()
        {
            var owner = new FlagDisposable();
            var s = new Http1ContentStream(Array.Empty<byte>(), new MemoryStream(), chunked: false, contentLength: 0, owner: owner);
            s.Dispose();
            Assert.True(owner.Disposed);
        }

        /// <summary>
        /// ReadAsync must honor the token while the inner read is pending (it used to run the blocking sync Read
        /// inside Task.Run, so a cancel/timeout during a body read had no effect).
        /// </summary>
        [Fact]
        public async Task ReadAsync_CancelsPendingInnerRead()
        {
            var inner = new ProgrammableDuplexStream(); // sync Read blocks forever, ReadAsync honors the token
            var s = new Http1ContentStream(Array.Empty<byte>(), inner, chunked: false, contentLength: 10, owner: null);
            using var cts = new CancellationTokenSource(TimeSpan.FromMilliseconds(200));

            Task<int> read = s.ReadAsync(new byte[10], 0, 10, cts.Token);
            Task done = await Task.WhenAny(read, Task.Delay(TimeSpan.FromSeconds(10)));

            Assert.Same(read, done);
            await Assert.ThrowsAnyAsync<OperationCanceledException>(() => read);
            inner.FeedComplete();
        }

        [Fact] // EOF before Content-Length bytes arrived is a truncated body, not a normal end.
        public void ContentLength_TruncatedBody_Throws()
        {
            var inner = new MemoryStream(Encoding.ASCII.GetBytes("HEL"));
            var s = new Http1ContentStream(Array.Empty<byte>(), inner, chunked: false, contentLength: 5, owner: null);
            Assert.Throws<IOException>(() => ReadAll(s));
        }

        [Theory] // EOF inside a chunk or before the last-chunk marker is a truncated body.
        [InlineData("5\r\npe")]
        [InlineData("4\r\nWiki\r\n")]
        public void Chunked_TruncatedBody_Throws(string data)
        {
            var s = new Http1ContentStream(Array.Empty<byte>(), new MemoryStream(Encoding.ASCII.GetBytes(data)),
                chunked: true, contentLength: null, owner: null);
            Assert.Throws<IOException>(() => ReadAll(s));
        }

        [Fact] // Bytes read ahead past the chunked terminator belong to the next response and must be handed back.
        public async Task Chunked_ReadAhead_IsReturnedAsUnconsumedPrefix()
        {
            const string data = "4\r\nWiki\r\n0\r\n\r\nNEXT";
            var s = new Http1ContentStream(Array.Empty<byte>(), new MemoryStream(Encoding.ASCII.GetBytes(data)),
                chunked: true, contentLength: null, owner: null);
            using var ms = new MemoryStream();
            await s.CopyToAsync(ms);
            Assert.Equal("Wiki", Encoding.ASCII.GetString(ms.ToArray()));
            Assert.Equal("NEXT", Encoding.ASCII.GetString(s.TakeUnconsumedPrefix()));
        }
    }
}

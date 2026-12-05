using System.IO;
using TqkLibrary.TlsClient.Native;
using TqkLibrary.TlsClient.Pooling;
using Xunit;

namespace TqkLibrary.TlsClient.Tests
{
    public class TlsConnectionPoolTests
    {
        /// <summary>A connection returned after the pool was disposed must be closed, not left in the dead pool.</summary>
        [Fact]
        public void Return_AfterDispose_DisposesConnection()
        {
            var pool = new TlsConnectionPool();
            pool.Dispose();
            var transport = new TrackingStream();
            var conn = new PooledConnection(new ImpersonatedTlsStream(transport, ownsInner: true), "http/1.1");

            pool.Return("example.com:443", conn);

            Assert.True(transport.Disposed);
            Assert.Null(pool.Rent("example.com:443"));
        }

        private sealed class TrackingStream : MemoryStream
        {
            public bool Disposed { get; private set; }
            protected override void Dispose(bool disposing)
            {
                Disposed = true;
                base.Dispose(disposing);
            }
        }
    }
}

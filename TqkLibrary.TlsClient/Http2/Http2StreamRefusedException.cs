using System.IO;

namespace TqkLibrary.TlsClient.Http2
{
    /// <summary>
    /// The server refused the stream before processing it: RST_STREAM with REFUSED_STREAM, or a stream id above
    /// the GOAWAY last-stream-id. Per RFC 9113 §8.7 such a request was not processed, so it is safe to retry
    /// whatever its method.
    /// </summary>
    internal sealed class Http2StreamRefusedException : IOException
    {
        public Http2StreamRefusedException(string message) : base(message) { }
    }
}

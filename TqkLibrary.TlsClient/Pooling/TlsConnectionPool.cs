using System;
using System.Collections.Concurrent;

namespace TqkLibrary.TlsClient.Pooling
{
    /// <summary>
    /// A simple idle-connection pool keyed by host:port. Connections are reused for sequential requests;
    /// a stale (server-closed) connection is detected when the next request fails and is discarded.
    /// </summary>
    internal sealed class TlsConnectionPool : IDisposable
    {
        private readonly ConcurrentDictionary<string, ConcurrentBag<PooledConnection>> _idle = new();
        private readonly int _maxIdlePerKey;
        private volatile bool _disposed;

        public TlsConnectionPool(int maxIdlePerKey = 8) => _maxIdlePerKey = maxIdlePerKey;

        public PooledConnection? Rent(string key)
            => _idle.TryGetValue(key, out var bag) && bag.TryTake(out var conn) ? conn : null;

        public void Return(string key, PooledConnection conn)
        {
            // A body drained after the owning handler was disposed must not park its connection in a dead pool.
            if (_disposed)
            {
                conn.Dispose();
                return;
            }
            ConcurrentBag<PooledConnection> bag = _idle.GetOrAdd(key, static _ => new ConcurrentBag<PooledConnection>());
            if (bag.Count >= _maxIdlePerKey)
            {
                conn.Dispose();
                return;
            }
            bag.Add(conn);
            if (_disposed) DisposeIdle(); // raced with Dispose: drain what we may have just added
        }

        public void Dispose()
        {
            _disposed = true;
            DisposeIdle();
        }

        private void DisposeIdle()
        {
            foreach (ConcurrentBag<PooledConnection> bag in _idle.Values)
                while (bag.TryTake(out PooledConnection? conn))
                    conn.Dispose();
            _idle.Clear();
        }
    }
}

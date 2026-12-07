"""
Change-aware memoization for COUNT-style reads.

Shared by /api/stats (projects page counter) and the paginated data endpoints.
Caches a value per key until the database changes. Version = (connection,
total_changes, PRAGMA data_version): any commit — through this connection or
another — bumps data_version and drops the cache, so there is no staleness.
Skipped inside an explicit transaction (the value may observe uncommitted rows).
"""

from threading import local


class CountCache:
    """Thread-local memoization keyed by an arbitrary hashable `key`.

    The cache lives per-thread (mirroring the thread-local SQLite connections in
    collector.db), so no locking is needed and a stale value can never leak across
    requests: `data_version` reflects commits from any connection.
    """

    def __init__(self):
        self._local = local()

    def get(self, cur, key, compute):
        conn = cur.connection
        if conn.in_transaction:
            # Inside an explicit transaction the value may observe uncommitted rows —
            # don't cache a value a later rollback could invalidate.
            return compute()
        version = (conn, conn.total_changes,
                   cur.execute("PRAGMA data_version").fetchone()[0])
        st = self._local
        if getattr(st, "version", None) != version:
            st.version = version
            st.entries = {}
        if key not in st.entries:
            st.entries[key] = compute()
        return st.entries[key]

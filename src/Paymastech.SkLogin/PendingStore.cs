namespace Paymastech.SkLogin;

public enum PendingState
{
    New,
    Challenged,
    Authenticated,
    Denied,
    Cancelled,
    Used,
}

/// <summary>What every stored request has: the key and the revision.</summary>
public interface ISidEntry
{
    string Sid { get; }
    /// <summary>Revision: the core adds one with every write. The store compares it, never changes it.</summary>
    long Rev { get; set; }
}

/// <summary>Sign-in request keyed by sid. A flat object, serialized to JSON for an external store.</summary>
public sealed class Pending<TUser> : ISidEntry
{
    public required string Sid { get; set; }
    public long Rev { get; set; }
    public long CreatedAt { get; set; }
    /// <summary>Request deadline; a resolved request lives one more TTL so the browser can pick up the outcome.</summary>
    public long ExpiresAt { get; set; }
    public PendingState State { get; set; }
    /// <summary>The browser that received the sid (for challenge v2).</summary>
    public RequestContext? Ctx { get; set; }
    /// <summary>Authenticated address of the request sender.</summary>
    public string? Sender { get; set; }
    public string? Code { get; set; }
    public int CodeAttempts { get; set; }
    /// <summary>Admitted user (Authenticated): for the session.</summary>
    public TUser? User { get; set; }
    /// <summary>Why access was refused (Denied).</summary>
    public string? Denied { get; set; }

    internal Pending<TUser> Copy() => (Pending<TUser>)MemberwiseClone();
}

/// <summary>
/// Request store keyed by sid; the same shape serves sign-in requests (<see cref="IPendingStore{TUser}"/>) and
/// data requests (<see cref="IDataRequestStore"/>). In-process memory by default. Several replicas need a shared
/// implementation (Paymastech.SkLogin.Redis, or your own): the browser and the phone are different clients, no
/// balancer can keep them on one process.
///
/// A shared store hands out copies, so two requests may read the same entry and both try to change it. The core
/// therefore writes every change under the revision it read. With <c>expectedRev</c> SetAsync and DeleteAsync go
/// through only if the stored entry has exactly that <see cref="ISidEntry.Rev"/>; otherwise (another revision, no
/// entry, an expired one) nothing changes and the answer is false. The comparison and the write must be one
/// atomic step of the store (a Lua script in Redis, UPDATE … WHERE rev = @rev in SQL): a get followed by a set is
/// not. Without a revision the operation is unconditional and answers true: the core writes a new request that
/// way. This is what keeps the code attempt limit and "the result is handed over once" true on several replicas.
/// </summary>
public interface ISidStore<TEntry> where TEntry : class, ISidEntry
{
    /// <summary>A copy of the entry, or null when there is none or it expired.</summary>
    Task<TEntry?> GetAsync(string sid, CancellationToken ct = default);
    /// <summary><paramref name="ttl"/>: how long until the entry must be dropped (with a margin for polling).</summary>
    Task<bool> SetAsync(TEntry entry, TimeSpan ttl, long? expectedRev = null, CancellationToken ct = default);
    Task<bool> DeleteAsync(string sid, long? expectedRev = null, CancellationToken ct = default);
}

/// <summary>Store of sign-in requests, see <see cref="ISidStore{TEntry}"/>.</summary>
public interface IPendingStore<TUser> : ISidStore<Pending<TUser>>
{
}

/// <summary>In-process memory: expired entries are swept on every access. Hands out and keeps copies, as a shared store does.</summary>
public sealed class MemoryPendingStore<TUser> : IPendingStore<TUser>
{
    private readonly MemorySidStore<Pending<TUser>> _items;

    public MemoryPendingStore(Func<long>? now = null)
    {
        _items = new MemorySidStore<Pending<TUser>>(entry => entry.Copy(), now);
    }

    public int Count => _items.Count;

    public Task<Pending<TUser>?> GetAsync(string sid, CancellationToken ct = default) => Task.FromResult(_items.Get(sid));

    public Task<bool> SetAsync(Pending<TUser> entry, TimeSpan ttl, long? expectedRev = null, CancellationToken ct = default) =>
        Task.FromResult(_items.Set(entry, ttl, expectedRev));

    public Task<bool> DeleteAsync(string sid, long? expectedRev = null, CancellationToken ct = default) =>
        Task.FromResult(_items.Delete(sid, expectedRev));
}

/// <summary>The memory behind both default stores (sign-in and data requests): copies of entries by sid with a drop time.</summary>
internal sealed class MemorySidStore<T> where T : class, ISidEntry
{
    private readonly Dictionary<string, (T Entry, long DropAt)> _items = new();
    private readonly Func<T, T> _copy;
    private readonly Func<long> _now;

    public MemorySidStore(Func<T, T> copy, Func<long>? now = null)
    {
        _copy = copy;
        _now = now ?? (() => DateTimeOffset.UtcNow.ToUnixTimeMilliseconds());
    }

    public int Count
    {
        get
        {
            lock (_items)
            {
                Sweep();
                return _items.Count;
            }
        }
    }

    public T? Get(string sid)
    {
        lock (_items)
        {
            Sweep();
            return _items.TryGetValue(sid, out var item) ? _copy(item.Entry) : null;
        }
    }

    public bool Set(T entry, TimeSpan ttl, long? expectedRev)
    {
        lock (_items)
        {
            Sweep();
            if (expectedRev is not null && !Holds(entry.Sid, expectedRev.Value)) return false;
            _items[entry.Sid] = (_copy(entry), _now() + (long)ttl.TotalMilliseconds);
            return true;
        }
    }

    public bool Delete(string sid, long? expectedRev)
    {
        lock (_items)
        {
            Sweep();
            if (expectedRev is not null && !Holds(sid, expectedRev.Value)) return false;
            _items.Remove(sid);
            return true;
        }
    }

    private bool Holds(string sid, long rev) => _items.TryGetValue(sid, out var item) && item.Entry.Rev == rev;

    private void Sweep()
    {
        var now = _now();
        foreach (var sid in _items.Where(item => item.Value.DropAt <= now).Select(item => item.Key).ToList())
            _items.Remove(sid);
    }
}

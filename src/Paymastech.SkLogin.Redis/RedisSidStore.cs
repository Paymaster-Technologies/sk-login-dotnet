using Paymastech.SkLogin.Crypto;
using StackExchange.Redis;

namespace Paymastech.SkLogin.Redis;

/// <summary>
/// The request store for a service that runs on several replicas; <see cref="RedisPendingStore{TUser}"/> keeps
/// sign-in requests, <see cref="RedisDataRequestStore"/> data requests, <see cref="RedisSaveStore"/> save requests.
///
/// A request is a Redis hash of two fields: rev, the revision in the clear, and data, the entry sealed with a
/// key derived from the server seed phrase (<see cref="EntrySeal"/>). Redis therefore sees the sid, the revision
/// and the time to live, and nothing of the entry: neither the code, nor the values the user sent, nor the
/// records the service hands over. The lifetime is
/// PEXPIRE with the ttl the core gives.
///
/// A conditional write or delete is one Lua script: compare rev with the expected one, then write. Redis runs a
/// script as a whole, so of two replicas that read the same revision exactly one gets through. Each script
/// touches one key, which also suits Redis Cluster.
/// </summary>
public class RedisSidStore<TEntry> : ISidStore<TEntry> where TEntry : class, ISidEntry
{
    /// <summary>The prefix when none is given: a request lives under &lt;prefix&gt;&lt;sid&gt;.</summary>
    public const string DefaultPrefix = "sk-login:";

    // KEYS[1] the request; ARGV[1] the expected revision or '' for an unconditional write, ARGV[2] the new
    // revision, ARGV[3] the sealed entry, ARGV[4] the time to live in ms. A missing or expired key has no rev
    // (HGET gives false), which equals no expected revision.
    private const string SetScript = """
        if ARGV[1] ~= '' and redis.call('HGET', KEYS[1], 'rev') ~= ARGV[1] then return 0 end
        redis.call('HSET', KEYS[1], 'rev', ARGV[2], 'data', ARGV[3])
        redis.call('PEXPIRE', KEYS[1], ARGV[4])
        return 1
        """;

    private const string DeleteScript = """
        if ARGV[1] ~= '' and redis.call('HGET', KEYS[1], 'rev') ~= ARGV[1] then return 0 end
        redis.call('DEL', KEYS[1])
        return 1
        """;

    private readonly IDatabase _redis;
    private readonly EntrySeal _seal;
    private readonly string _prefix;

    /// <param name="redis">The database of a StackExchange.Redis connection (multiplexer.GetDatabase()).</param>
    /// <param name="identity">The server identity, the same one the service is configured with: the entries are
    /// sealed with a key derived from it, so every replica with this seed phrase reads them and Redis does not.</param>
    /// <param name="prefix">Key prefix.</param>
    public RedisSidStore(IDatabase redis, IdentityKeys identity, string prefix = DefaultPrefix)
    {
        _redis = redis;
        _seal = new EntrySeal(identity);
        _prefix = prefix;
    }

    public async Task<TEntry?> GetAsync(string sid, CancellationToken ct = default)
    {
        var data = await _redis.HashGetAsync(_prefix + sid, "data");
        return data.IsNull ? null : _seal.Open<TEntry>(sid, data.ToString());
    }

    public async Task<bool> SetAsync(TEntry entry, TimeSpan ttl, long? expectedRev = null, CancellationToken ct = default)
    {
        // PEXPIRE takes whole milliseconds; with none left the key is dropped at once.
        var ms = Math.Max(0, (long)Math.Ceiling(ttl.TotalMilliseconds));
        var done = await _redis.ScriptEvaluateAsync(
            SetScript,
            new RedisKey[] { _prefix + entry.Sid },
            new RedisValue[] { Expected(expectedRev), entry.Rev, _seal.Seal(entry), ms });
        return (long)done == 1;
    }

    public async Task<bool> DeleteAsync(string sid, long? expectedRev = null, CancellationToken ct = default)
    {
        var done = await _redis.ScriptEvaluateAsync(DeleteScript, new RedisKey[] { _prefix + sid }, new RedisValue[] { Expected(expectedRev) });
        return (long)done == 1;
    }

    private static RedisValue Expected(long? rev) => rev is null ? string.Empty : rev.Value;
}

/// <summary>Sign-in requests in Redis: Store of the sign-in options.</summary>
public sealed class RedisPendingStore<TUser> : RedisSidStore<Pending<TUser>>, IPendingStore<TUser>
{
    /// <inheritdoc cref="RedisSidStore{TEntry}(IDatabase, IdentityKeys, string)"/>
    public RedisPendingStore(IDatabase redis, IdentityKeys identity, string prefix = DefaultPrefix) : base(redis, identity, prefix)
    {
    }
}

/// <summary>Data requests in Redis: Store of the data request options. Between the app's envelope and the poll
/// of the page the entry holds the values the user sent, sealed.</summary>
public sealed class RedisDataRequestStore : RedisSidStore<DataPending>, IDataRequestStore
{
    /// <inheritdoc cref="RedisSidStore{TEntry}(IDatabase, IdentityKeys, string)"/>
    public RedisDataRequestStore(IDatabase redis, IdentityKeys identity, string prefix = DefaultPrefix) : base(redis, identity, prefix)
    {
    }
}

/// <summary>Save requests in Redis: Store of the save options. Until the app takes the packet the entry holds
/// the records the service hands over, sealed.</summary>
public sealed class RedisSaveStore : RedisSidStore<SavePending>, ISaveStore
{
    /// <inheritdoc cref="RedisSidStore{TEntry}(IDatabase, IdentityKeys, string)"/>
    public RedisSaveStore(IDatabase redis, IdentityKeys identity, string prefix = DefaultPrefix) : base(redis, identity, prefix)
    {
    }
}

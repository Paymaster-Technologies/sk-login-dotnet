// What the demo shares between replicas when REDIS_URL is set, and keeps in process memory otherwise: the
// sign-in sessions and the bus that tells the replica holding a page's event stream that a request changed on
// another one. (The requests themselves are shared by the Redis stores, see Program.cs.)

using System.Collections.Concurrent;
using StackExchange.Redis;

/// <summary>Demo sessions: token to the address that signed in.</summary>
sealed class Sessions
{
    private readonly ConcurrentDictionary<string, string> _memory = new();
    private readonly IDatabase? _redis;

    public Sessions(IConnectionMultiplexer? redis)
    {
        _redis = redis?.GetDatabase();
    }

    private static RedisKey Key(string token) => "demo:session:" + token;

    public async Task<string?> GetAsync(string token)
    {
        if (_redis is null) return _memory.GetValueOrDefault(token);
        var address = await _redis.StringGetAsync(Key(token));
        return address.IsNull ? null : address.ToString();
    }

    public async Task SetAsync(string token, string address)
    {
        if (_redis is null) _memory[token] = address;
        else await _redis.StringSetAsync(Key(token), address, TimeSpan.FromDays(1));
    }

    public async Task RemoveAsync(string token)
    {
        if (_redis is null) _memory.TryRemove(token, out _);
        else await _redis.KeyDeleteAsync(Key(token));
    }
}

/// <summary>
/// "A request changed": from OnState of the service to the event streams of the pages. Only the sid travels over
/// the bus: the page answers a signal by asking status with its own session. With Redis the signal goes through
/// pub/sub, so it reaches the page whichever replica the app posted to.
/// </summary>
sealed class StateBus
{
    private static readonly RedisChannel Channel = RedisChannel.Literal("demo:sk-state");
    private readonly ConcurrentDictionary<Guid, (string Sid, Action Wake)> _listeners = new();
    private readonly ISubscriber? _redis;

    public StateBus(IConnectionMultiplexer? redis)
    {
        _redis = redis?.GetSubscriber();
        _redis?.Subscribe(Channel, (_, sid) => Raise(sid.ToString()));
    }

    /// <summary>A request changed its state (OnState).</summary>
    public async Task PublishAsync(string sid)
    {
        if (_redis is null) Raise(sid);
        else await _redis.PublishAsync(Channel, sid);
    }

    /// <summary>Wake the listener on every change of the request, until disposed.</summary>
    public IDisposable Listen(string sid, Action wake)
    {
        var id = Guid.NewGuid();
        _listeners[id] = (sid, wake);
        return new Listener(() => _listeners.TryRemove(id, out _));
    }

    private void Raise(string sid)
    {
        foreach (var listener in _listeners.Values.Where(listener => listener.Sid == sid)) listener.Wake();
    }

    private sealed class Listener(Action stop) : IDisposable
    {
        public void Dispose() => stop();
    }
}

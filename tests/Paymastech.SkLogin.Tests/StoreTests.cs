using System.Text.Json;

namespace Paymastech.SkLogin.Tests;

/// <summary>A store that round-trips entries through JSON and gives way before every operation, as a store
/// over the network does: requests that run together really do read the same entry.</summary>
internal class JsonStore<TEntry> : ISidStore<TEntry> where TEntry : class, ISidEntry
{
    private readonly Dictionary<string, string> _items = new();

    public int Count
    {
        get
        {
            lock (_items) return _items.Count;
        }
    }

    public async Task<TEntry?> GetAsync(string sid, CancellationToken ct = default)
    {
        await Task.Yield();
        lock (_items) return _items.TryGetValue(sid, out var json) ? JsonSerializer.Deserialize<TEntry>(json) : null;
    }

    public async Task<bool> SetAsync(TEntry entry, TimeSpan ttl, long? expectedRev = null, CancellationToken ct = default)
    {
        Assert.True(ttl > TimeSpan.Zero);
        await Task.Yield();
        lock (_items)
        {
            if (expectedRev is not null && !Holds(entry.Sid, expectedRev.Value)) return false;
            _items[entry.Sid] = JsonSerializer.Serialize(entry);
            return true;
        }
    }

    public async Task<bool> DeleteAsync(string sid, long? expectedRev = null, CancellationToken ct = default)
    {
        await Task.Yield();
        lock (_items)
        {
            if (expectedRev is not null && !Holds(sid, expectedRev.Value)) return false;
            _items.Remove(sid);
            return true;
        }
    }

    private bool Holds(string sid, long rev) =>
        _items.TryGetValue(sid, out var json) && JsonSerializer.Deserialize<TEntry>(json)!.Rev == rev;
}

internal sealed class JsonPendingStore : JsonStore<Pending<string>>, IPendingStore<string>
{
}

internal sealed class JsonDataStore : JsonStore<DataPending>, IDataRequestStore
{
}

internal sealed class JsonSaveStore : JsonStore<SavePending>, ISaveStore
{
}

/// <summary>Requests that arrive together.</summary>
internal static class Together
{
    /// <summary>Runs <paramref name="count"/> calls at once; a refusal is collected as its HTTP status.</summary>
    public static async Task<(List<T> Done, List<int> Refused)> Run<T>(int count, Func<int, Task<T>> call)
    {
        var done = new List<T>();
        var refused = new List<int>();
        var gate = new TaskCompletionSource(TaskCreationOptions.RunContinuationsAsynchronously);
        var calls = Enumerable.Range(0, count).Select(i => Task.Run(async () =>
        {
            await gate.Task;
            try
            {
                var result = await call(i);
                lock (done) done.Add(result);
            }
            catch (LoginException e)
            {
                lock (refused) refused.Add(e.Status);
            }
        })).ToList();
        gate.SetResult();
        await Task.WhenAll(calls);
        refused.Sort();
        return (done, refused);
    }
}

/// <summary>What the core relies on in any request store (<see cref="ISidStore{TEntry}"/>). A store of your own
/// passes the same checks: derive from this class and give it the store. The facts are skippable for a store that
/// needs a server the machine may not have (Redis).</summary>
public abstract class StoreContract
{
    protected abstract ISidStore<Pending<string>> Store { get; }

    /// <summary>Let the time go by: a fake clock for memory, a real wait for a store with its own.</summary>
    protected abstract Task Pass(TimeSpan time);

    private static readonly TimeSpan Minute = TimeSpan.FromMinutes(1);

    private static Pending<string> Entry(string sid, long rev = 0, string? code = null) =>
        new() { Sid = sid, Rev = rev, State = PendingState.Challenged, Code = code, Ctx = new RequestContext("1.2.3.4", "UA", "macOS") };

    private static string NewSid() => "contract-" + Guid.NewGuid().ToString("N");

    [SkippableFact]
    public async Task HandsOutAndKeepsCopies()
    {
        var sid = NewSid();
        var given = Entry(sid, code: "111111");
        Assert.True(await Store.SetAsync(given, Minute));
        given.Code = "changed after set";
        var read = (await Store.GetAsync(sid))!;
        Assert.Equal("111111", read.Code);
        Assert.Equal(PendingState.Challenged, read.State);
        Assert.Equal("1.2.3.4", read.Ctx!.Ip);
        read.Code = "changed after get";
        Assert.Equal("111111", (await Store.GetAsync(sid))!.Code);
        Assert.Null(await Store.GetAsync(NewSid()));
    }

    [SkippableFact]
    public async Task WritesUnderARevisionOnlyWhenItIsTheStoredOne()
    {
        var sid = NewSid();
        // No entry: a conditional write has nothing to replace.
        Assert.False(await Store.SetAsync(Entry(sid, 1), Minute, 0));
        Assert.Null(await Store.GetAsync(sid));

        Assert.True(await Store.SetAsync(Entry(sid, 0, "first"), Minute));
        Assert.False(await Store.SetAsync(Entry(sid, 6, "stale"), Minute, 5));
        Assert.Equal("first", (await Store.GetAsync(sid))!.Code);
        Assert.True(await Store.SetAsync(Entry(sid, 1, "second"), Minute, 0));
        var read = (await Store.GetAsync(sid))!;
        Assert.Equal((1L, "second"), (read.Rev, read.Code));
        // The revision that was just replaced no longer opens the entry.
        Assert.False(await Store.SetAsync(Entry(sid, 1, "late"), Minute, 0));
        // Without a revision the write is unconditional.
        Assert.True(await Store.SetAsync(Entry(sid, 0, "fresh"), Minute));
        Assert.Equal("fresh", (await Store.GetAsync(sid))!.Code);
    }

    [SkippableFact]
    public async Task DeletesUnderARevisionOnlyWhenItIsTheStoredOne()
    {
        var sid = NewSid();
        Assert.False(await Store.DeleteAsync(sid, 0));
        Assert.True(await Store.SetAsync(Entry(sid, 3), Minute));
        Assert.False(await Store.DeleteAsync(sid, 2));
        Assert.NotNull(await Store.GetAsync(sid));
        Assert.True(await Store.DeleteAsync(sid, 3));
        Assert.Null(await Store.GetAsync(sid));
        Assert.False(await Store.DeleteAsync(sid, 3));
        // Without a revision: true whether or not there was an entry.
        Assert.True(await Store.DeleteAsync(sid));
    }

    [SkippableFact]
    public async Task LetsExactlyOneOfSeveralThrough()
    {
        var sid = NewSid();
        Assert.True(await Store.SetAsync(Entry(sid), Minute));
        var (writers, _) = await Together.Run(8, i => Store.SetAsync(Entry(sid, 1, "writer " + i), Minute, 0));
        Assert.Equal(1, writers.Count(won => won));
        var (takers, _) = await Together.Run(8, _ => Store.DeleteAsync(sid, 1));
        Assert.Equal(1, takers.Count(won => won));
        Assert.Null(await Store.GetAsync(sid));
    }

    [SkippableFact]
    public async Task DropsAnEntryWhenItsLifetimeIsOver()
    {
        var sid = NewSid();
        Assert.True(await Store.SetAsync(Entry(sid), TimeSpan.FromMilliseconds(200)));
        Assert.NotNull(await Store.GetAsync(sid));
        await Pass(TimeSpan.FromMilliseconds(400));
        Assert.Null(await Store.GetAsync(sid));
        // An expired entry is no entry for a conditional write either.
        Assert.False(await Store.SetAsync(Entry(sid, 1), Minute, 0));
        Assert.False(await Store.DeleteAsync(sid, 0));
    }
}

public class MemoryStoreContract : StoreContract
{
    private long _now = 1_700_000_000_000;
    private readonly MemoryPendingStore<string> _store;

    public MemoryStoreContract()
    {
        _store = new MemoryPendingStore<string>(() => _now);
    }

    protected override ISidStore<Pending<string>> Store => _store;

    protected override Task Pass(TimeSpan time)
    {
        _now += (long)time.TotalMilliseconds;
        return Task.CompletedTask;
    }
}

/// <summary>The same checks on the test store the race tests run over: it has no clock, so not the lifetime.</summary>
public class JsonStoreKeepsTheContract
{
    [Fact]
    public async Task OneOfSeveralWritersAndTakersGetsThrough()
    {
        var store = new JsonPendingStore();
        var entry = new Pending<string> { Sid = "s" };
        await store.SetAsync(entry, TimeSpan.FromMinutes(1));
        entry.Rev = 1;
        var (writers, _) = await Together.Run(8, _ => store.SetAsync(entry, TimeSpan.FromMinutes(1), 0));
        Assert.Equal(1, writers.Count(won => won));
        var (takers, _) = await Together.Run(8, _ => store.DeleteAsync("s", 1));
        Assert.Equal(1, takers.Count(won => won));
        Assert.Equal(0, store.Count);
    }
}

/// <summary>The memory store of save requests keeps the same promises: it holds the records of the service
/// until the app takes them.</summary>
public class MemorySaveStoreTests
{
    private long _now = 1_700_000_000_000;

    private static SavePending Entry(long rev = 0, string? packet = "{\"v\":1}") =>
        new() { Sid = "s", Rev = rev, Owner = "o", State = SaveState.Challenged, Packet = packet, Count = 1, Items = new() { new ContextItem("Order", "#17") } };

    [Fact]
    public async Task HandsOutCopiesWritesUnderTheRevisionAndDropsWhenTheLifetimeIsOver()
    {
        var store = new MemorySaveStore(() => _now);
        var given = Entry();
        Assert.True(await store.SetAsync(given, TimeSpan.FromMinutes(1)));
        given.Packet = "changed after set";
        var read = (await store.GetAsync("s"))!;
        Assert.Equal(("{\"v\":1}", SaveState.Challenged, "#17"), (read.Packet, read.State, read.Items![0].Value));
        read.Packet = "changed after get";
        Assert.Equal("{\"v\":1}", (await store.GetAsync("s"))!.Packet);

        // The hand-over wipes the packet under the revision that was read; a stale writer does not bring it back.
        Assert.True(await store.SetAsync(Entry(1, null), TimeSpan.FromMinutes(1), 0));
        Assert.False(await store.SetAsync(Entry(1), TimeSpan.FromMinutes(1), 0));
        Assert.Null((await store.GetAsync("s"))!.Packet);
        Assert.False(await store.DeleteAsync("s", 0));
        Assert.Equal(1, store.Count);

        _now += 60_001;
        Assert.Null(await store.GetAsync("s"));
        Assert.Equal(0, store.Count);
        Assert.False(await store.SetAsync(Entry(2), TimeSpan.FromMinutes(1), 1));
    }
}

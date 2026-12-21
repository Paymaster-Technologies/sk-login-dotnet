using System.Text;
using System.Text.Json;
using Paymastech.SkLogin.Crypto;
using Paymastech.SkLogin.Redis;
using StackExchange.Redis;

namespace Paymastech.SkLogin.Tests;

/// <summary>A live Redis for the tests: REDIS_URL=redis://127.0.0.1:6379 dotnet test. Without it they are skipped
/// (the same store contract still runs on the memory store).</summary>
internal static class LiveRedis
{
    private static readonly string? Url = Environment.GetEnvironmentVariable("REDIS_URL");
    private static readonly Lazy<ConnectionMultiplexer> Shared = new(Connect);

    /// <summary>Every run under its own prefix: the Redis may be shared with something else.</summary>
    public static readonly string Prefix = $"sk-login-test:{Guid.NewGuid():N}:";

    public static bool Available => !string.IsNullOrEmpty(Url);

    public static IDatabase Database => Shared.Value.GetDatabase();

    /// <summary>A connection of its own, as another replica has.</summary>
    public static ConnectionMultiplexer Connect()
    {
        Skip.IfNot(Available, "set REDIS_URL to run against a live Redis");
        var uri = new Uri(Url!);
        return ConnectionMultiplexer.Connect($"{uri.Host}:{uri.Port}");
    }
}

public class RedisStoreContract : StoreContract
{
    private static readonly IdentityKeys Server = Identity.DeriveIdentityKeys(Identity.GenerateMnemonic());

    protected override ISidStore<Pending<string>> Store => new RedisPendingStore<string>(LiveRedis.Database, Server, LiveRedis.Prefix);

    protected override Task Pass(TimeSpan time) => Task.Delay(time);
}

public class RedisTests
{
    private const string Target = "demo.example";
    private readonly IdentityKeys _server = Identity.DeriveIdentityKeys(Identity.GenerateMnemonic());

    private static string Clear(RedisValue sealedEntry) => Encoding.Latin1.GetString(Convert.FromBase64String(sealedEntry.ToString()));

    [SkippableFact]
    public async Task KeepsInRedisTheRevisionAndASealedEntryWithTheLifetimeTheCoreGave()
    {
        var redis = LiveRedis.Database;
        var store = new RedisDataRequestStore(redis, _server, LiveRedis.Prefix);
        var entry = new DataPending { Sid = Guid.NewGuid().ToString("N"), Rev = 4, Kind = Kinds.CardDetails, Owner = "o", Fields = new() { "pan" }, Values = new() { ["pan"] = "4111 1111 1111 1111" } };
        await store.SetAsync(entry, TimeSpan.FromSeconds(30));
        var key = LiveRedis.Prefix + entry.Sid;
        var raw = (await redis.HashGetAllAsync(key)).ToDictionary(field => field.Name.ToString(), field => field.Value);
        Assert.Equal(new[] { "data", "rev" }, raw.Keys.Order());
        Assert.Equal("4", raw["rev"].ToString());
        Assert.DoesNotContain("4111", Clear(raw["data"]));
        Assert.DoesNotContain("pan", Clear(raw["data"]));
        Assert.InRange((await redis.KeyTimeToLiveAsync(key))!.Value.TotalMilliseconds, 25_000, 30_000);
        Assert.Equal("4111 1111 1111 1111", (await store.GetAsync(entry.Sid))!.Values!["pan"]);
        // A later write sets the lifetime anew.
        entry.Rev = 5;
        Assert.True(await store.SetAsync(entry, TimeSpan.FromSeconds(5), 4));
        Assert.InRange((await redis.KeyTimeToLiveAsync(key))!.Value.TotalMilliseconds, 1, 5_000);
        Assert.True(await store.DeleteAsync(entry.Sid, 5));
    }

    [SkippableFact]
    public async Task DoesNotOpenTheEntriesOfAServerWithAnotherSeedPhrase()
    {
        var sid = Guid.NewGuid().ToString("N");
        await new RedisPendingStore<string>(LiveRedis.Database, _server, LiveRedis.Prefix).SetAsync(new Pending<string> { Sid = sid }, TimeSpan.FromSeconds(30));
        var other = new RedisPendingStore<string>(LiveRedis.Database, Identity.DeriveIdentityKeys(Identity.GenerateMnemonic()), LiveRedis.Prefix);
        Assert.Contains("seed phrase", (await Assert.ThrowsAsync<InvalidOperationException>(() => other.GetAsync(sid))).Message);
    }

    // Two replicas: each its own core and its own connection, one Redis, no stickiness. The page talks to one,
    // the phone to the other.

    private SkLogin<string> LoginReplica() => new(new SkLoginOptions<string>
    {
        Identity = _server,
        Site = Target,
        Access = address => ValueTask.FromResult(AccessDecision<string>.Granted("user:" + address)),
        Store = new RedisPendingStore<string>(LiveRedis.Connect().GetDatabase(), _server, LiveRedis.Prefix),
    });

    private SkDataRequest DataReplica() => new(new SkDataRequestOptions
    {
        Identity = _server,
        Site = Target,
        Store = new RedisDataRequestStore(LiveRedis.Connect().GetDatabase(), _server, LiveRedis.Prefix),
    });

    private SkSave SaveReplica() => new(new SkSaveOptions
    {
        Identity = _server,
        Site = Target,
        Store = new RedisSaveStore(LiveRedis.Connect().GetDatabase(), _server, LiveRedis.Prefix),
    });

    [SkippableFact]
    public async Task SignsInWithThePageOnOneReplicaAndThePhoneOnTheOther()
    {
        var (a, b) = (LoginReplica(), LoginReplica());
        var app = new FakeApp(_server.Address);
        var init = await a.InitAsync(new RequestContext("1.2.3.4", "UA", "macOS"));
        var code = app.CodeFrom(await b.HandleEnvelopeAsync(app.Request(init.Sid)), init.Sid);
        Assert.Equal("challenged", (await a.PollAsync(init.Sid)).State);
        Assert.IsType<EnvelopeReply.CodeAccepted>(await a.HandleEnvelopeAsync(app.Code(init.Sid, code)));
        // Both replicas are polled at once: the session is issued once.
        var (polls, _) = await Together.Run(4, i => (i % 2 == 0 ? a : b).PollAsync(init.Sid));
        Assert.Equal("user:" + app.Keys.Address, Assert.Single(polls, poll => poll.State == "authenticated").User);
        Assert.Equal(3, polls.Count(poll => poll.State == "expired"));
    }

    [SkippableFact]
    public async Task CountsWrongCodesAcrossTheReplicas()
    {
        var (a, b) = (LoginReplica(), LoginReplica());
        var app = new FakeApp(_server.Address);
        var init = await a.InitAsync();
        await b.HandleEnvelopeAsync(app.Request(init.Sid));
        var (_, refused) = await Together.Run(12, i => (i % 2 == 0 ? a : b).SubmitCodeAsync(init.Sid, "000000"));
        Assert.Equal(new[] { 400, 400, 400, 400, 404, 404, 404, 404, 404, 404, 404, 410 }, refused);
    }

    [SkippableFact]
    public async Task HandsTheCardToThePageOnceWhicheverReplicaThePollReaches()
    {
        var (a, b) = (DataReplica(), DataReplica());
        var app = new FakeDataApp(_server.Address);
        var owner = SkDataRequest.OwnerKey("session-token");
        var fields = new[] { "pan", "exp" };
        var init = await a.InitAsync(Kinds.CardDetails, owner, new RequestContext("1.2.3.4", "UA", "macOS"), fields);
        var code = app.CodeFrom(await b.HandleEnvelopeAsync(app.Request(init.Sid, Kinds.CardDetails, fields)), init.Sid, Kinds.CardDetails);
        var values = new Dictionary<string, string> { ["pan"] = "4111 1111 1111 1111", ["exp"] = "12/29" };
        await a.HandleEnvelopeAsync(app.Data(init.Sid, Kinds.CardDetails, code, values, fields));
        // The card waits for the page in Redis: sealed.
        var key = LiveRedis.Prefix + init.Sid;
        Assert.DoesNotContain("4111", Clear(await LiveRedis.Database.HashGetAsync(key, "data")));
        var (polls, _) = await Together.Run(3, i => (i % 2 == 0 ? b : a).PollAsync(init.Sid, owner));
        Assert.Equal(values, Assert.Single(polls, poll => poll.State == "filled").Values);
        Assert.False(await LiveRedis.Database.KeyExistsAsync(key));
    }

    [SkippableFact]
    public async Task HandsTheRecordsToTheAppOnceWhicheverReplicaItsClaimsReach()
    {
        var (a, b) = (SaveReplica(), SaveReplica());
        var app = new FakeSaveApp(_server.Address);
        var owner = SkDataRequest.OwnerKey("session-token");
        var card = new SaveRecord { Type = "demo.example:gift-card", TypeName = "Gift card", Fields = new[] { new SaveField { Key = "code", Name = "Code", Value = "7QX9-2MLD" } } };
        var init = await a.InitAsync(new[] { card }, owner, new RequestContext("1.2.3.4", "UA", "macOS"), items: new[] { new ContextItem("Order", "#17") });
        // The records wait for the app in Redis: sealed, with the lifetime the core gave.
        var key = LiveRedis.Prefix + init.Sid;
        Assert.DoesNotContain("7QX9", Clear(await LiveRedis.Database.HashGetAsync(key, "data")));
        Assert.DoesNotContain("gift-card", Clear(await LiveRedis.Database.HashGetAsync(key, "data")));
        Assert.InRange((await LiveRedis.Database.KeyTimeToLiveAsync(key))!.Value.TotalMilliseconds, 200_000, 240_000);

        // The phone reaches the other replica; the page is asked on either.
        var first = Assert.IsType<SaveReply.Challenge>(await b.HandleEnvelopeAsync(app.Request(init.Sid)));
        var code = app.Open(first.Armored, "sk-save-challenge", init.Sid).Text.Trim();
        Assert.IsType<SaveReply.Waiting>(await a.HandleEnvelopeAsync(app.Claim(init.Sid, code)));
        Assert.Equal(new SavePoll("waiting", Code: code, Sender: app.Keys.Address), await b.PollAsync(init.Sid, owner) with { ExpiresInMs = null });
        await b.ApproveAsync(init.Sid, owner);

        // The app repeats its claim and the repeats land on both replicas at once: one packet.
        var (done, refused) = await Together.Run(6, i => (i % 2 == 0 ? a : b).HandleEnvelopeAsync(app.Claim(init.Sid, code)));
        var packet = Assert.IsType<SaveReply.Packet>(Assert.Single(done));
        Assert.Contains("7QX9", app.Open(packet.Armored, "sk-save", init.Sid).Text);
        Assert.Equal(Enumerable.Repeat(409, 5), refused);
        // Handed over: the store no longer holds the records.
        var left = (await new RedisSaveStore(LiveRedis.Database, _server, LiveRedis.Prefix).GetAsync(init.Sid))!;
        Assert.Equal((SaveState.Delivered, null, null), (left.State, left.Packet, left.Code));

        Assert.Equal(new SaveReply.Saved(app.Keys.Address, 1), await b.HandleEnvelopeAsync(app.Done(init.Sid, 1)));
        Assert.Equal(new SavePoll("saved", Sender: app.Keys.Address, Saved: 1), await a.PollAsync(init.Sid, owner));
    }

    [SkippableFact]
    public async Task DeclineOnOneReplicaRefusesTheAppOnTheOther()
    {
        var (a, b) = (SaveReplica(), SaveReplica());
        var app = new FakeSaveApp(_server.Address);
        var owner = SkDataRequest.OwnerKey("session-token");
        var note = new SaveRecord { Type = "text-note", TypeName = "Note", Fields = new[] { new SaveField { Key = "text", Name = "Text", Value = "recovery codes" } } };
        var init = await a.InitAsync(new[] { note }, owner);
        var first = Assert.IsType<SaveReply.Challenge>(await b.HandleEnvelopeAsync(app.Request(init.Sid)));
        var code = app.Open(first.Armored, "sk-save-challenge", init.Sid).Text.Trim();
        Assert.IsType<SaveReply.Waiting>(await b.HandleEnvelopeAsync(app.Claim(init.Sid, code)));
        await a.DeclineAsync(init.Sid, owner);
        var refusal = await Assert.ThrowsAsync<LoginException>(() => b.HandleEnvelopeAsync(app.Claim(init.Sid, code)));
        Assert.Equal((403, RefusalCode.Declined), (refusal.Status, refusal.Code));
        Assert.Null((await new RedisSaveStore(LiveRedis.Database, _server, LiveRedis.Prefix).GetAsync(init.Sid))!.Packet);
    }
}

public class EntrySealTests
{
    private readonly IdentityKeys _server = Identity.DeriveIdentityKeys(Identity.GenerateMnemonic());

    private static DataPending Entry() =>
        new() { Sid = "sid-1", Rev = 3, Kind = Kinds.CardDetails, Owner = "o", Fields = new() { "pan" }, State = DataRequestState.Filled, Values = new() { ["pan"] = "4111 1111 1111 1111" } };

    [Fact]
    public void OpensWhatItSealedOnAnyReplicaWithTheSameIdentity()
    {
        var opened = new EntrySeal(_server).Open<DataPending>("sid-1", new EntrySeal(_server).Seal(Entry()));
        Assert.Equal(JsonSerializer.Serialize(Entry()), JsonSerializer.Serialize(opened));
    }

    [Fact]
    public void ShowsNothingOfTheEntryAndSealsTheSameEntryDifferentlyEveryTime()
    {
        var seal = new EntrySeal(_server);
        var sealedEntry = seal.Seal(Entry());
        var raw = Encoding.Latin1.GetString(Convert.FromBase64String(sealedEntry));
        Assert.DoesNotContain("4111", raw);
        Assert.DoesNotContain("sid-1", raw);
        Assert.NotEqual(sealedEntry, seal.Seal(Entry()));
    }

    [Fact]
    public void DoesNotOpenUnderAnotherSidWithAnotherIdentityOrAfterAChange()
    {
        var seal = new EntrySeal(_server);
        var sealedEntry = seal.Seal(Entry());
        Assert.Throws<InvalidOperationException>(() => seal.Open<DataPending>("sid-2", sealedEntry));
        var other = new EntrySeal(Identity.DeriveIdentityKeys(Identity.GenerateMnemonic()));
        Assert.Contains("seed phrase", Assert.Throws<InvalidOperationException>(() => other.Open<DataPending>("sid-1", sealedEntry)).Message);
        var bytes = Convert.FromBase64String(sealedEntry);
        bytes[30] ^= 1;
        Assert.Throws<InvalidOperationException>(() => seal.Open<DataPending>("sid-1", Convert.ToBase64String(bytes)));
    }
}

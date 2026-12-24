using System.Text.Json;
using Paymastech.SkLogin.Crypto;

namespace Paymastech.SkLogin.Tests;

/// <summary>Fake app (protocol § 4.8): sk-save-request, the code from the challenge, sk-save-claim with the
/// code in meta, the packet from the sk-save envelope, sk-save-done or sk-save-cancel.</summary>
internal sealed class FakeSaveApp
{
    public IdentityKeys Keys { get; } = Identity.DeriveIdentityKeys(Identity.GenerateMnemonic());
    private readonly string _server;
    private readonly string _target;

    public FakeSaveApp(string server, string target = SaveTests.Target)
    {
        _server = server;
        _target = target;
    }

    private string Envelope_(string meta) => Envelope.Encrypt(Keys, _server, string.Empty, meta);

    public string Request(string sid, int challenge = Context.ChallengeV1) => Envelope_(SkSave.SaveMeta(_target, "sk-save-request", sid, challenge: challenge));
    public string Claim(string sid, string code) => Envelope_(SkSave.SaveMeta(_target, "sk-save-claim", sid, code));
    public string Done(string sid, int? saved = null) => Envelope_(SkSave.SaveMeta(_target, "sk-save-done", sid, saved: saved));
    public string Cancel(string sid) => Envelope_(SkSave.SaveMeta(_target, "sk-save-cancel", sid));

    /// <summary>An envelope with meta.data as given: for shapes the app never sends.</summary>
    public string Raw(string type, Dictionary<string, object> data)
    {
        var full = new Dictionary<string, object> { ["target"] = _target, ["v"] = SkLogin.Version };
        foreach (var (key, value) in data) full[key] = value;
        return Envelope_(JsonSerializer.Serialize(new Dictionary<string, object> { ["type"] = type, ["data"] = full }));
    }

    /// <summary>Opens a reply of the server: it must come from the server and name the request.</summary>
    public (string Text, JsonElement Data) Open(string body, string type, string sid)
    {
        var armored = Envelope.ExtractArmor(body);
        Assert.Equal(_server, Envelope.SenderAddress(armored));
        var content = Envelope.Decrypt(Keys.X25519Private, armored);
        var meta = JsonDocument.Parse(content.Meta!).RootElement;
        Assert.Equal(type, meta.GetProperty("type").GetString());
        Assert.Equal(_target, meta.GetProperty("data").GetProperty("target").GetString());
        Assert.Equal(sid, meta.GetProperty("data").GetProperty("sid").GetString());
        return (content.Text, meta.GetProperty("data"));
    }
}

public class SaveTests
{
    public const string Target = "demo.example";

    // The protocol vectors of the app (secret_keeper: tools/test_vectors, section save), the app's list of
    // packets where the rules read differently on the three platforms (save_edge_packets.json there: error is
    // the answer of the app, net the refusal of this library where it is stricter) and the envelopes recorded
    // by the app's own code; scripts/sync_fixtures.sh copies all three.
    private static readonly JsonElement Vectors = Load("test_vectors.json").GetProperty("save");
    private static readonly JsonElement Edge = Load("save_edge_packets.json");
    private static readonly JsonElement App = Load("app_fixtures.json").GetProperty("save");

    private static JsonElement Load(string name) =>
        JsonDocument.Parse(File.ReadAllText(Path.Combine(AppContext.BaseDirectory, "Fixtures", name))).RootElement;

    private static readonly SaveRecord GiftCard = new()
    {
        Type = "demo.example:gift-card",
        TypeName = "Gift card",
        Title = "Card for 30",
        Description = "Name the code at the checkout.",
        Fields = new[]
        {
            new SaveField { Key = "number", Name = "Number", Value = "4400 1234", Copy = true },
            new SaveField { Key = "code", Name = "Code", Value = "7QX9-2MLD", Type = SaveFieldKind.Secret },
        },
    };

    private const string GiftCardJson =
        "{\"type\":\"demo.example:gift-card\",\"typeName\":\"Gift card\",\"title\":\"Card for 30\",\"description\":\"Name the code at the checkout.\","
        + "\"fields\":[{\"key\":\"number\",\"name\":\"Number\",\"value\":\"4400 1234\",\"copy\":true},{\"key\":\"code\",\"name\":\"Code\",\"value\":\"7QX9-2MLD\",\"type\":\"secret\"}]}";

    private static readonly SaveRecord Password = new()
    {
        Type = "login-password",
        TypeName = "Password",
        Fields = new[]
        {
            new SaveField { Key = "login", Name = "Login", Value = "ivan" },
            new SaveField { Key = "password", Name = "Password", Value = "p@ss", Type = SaveFieldKind.Secret },
        },
    };

    private const string PasswordJson =
        "{\"type\":\"login-password\",\"typeName\":\"Password\",\"fields\":[{\"key\":\"login\",\"name\":\"Login\",\"value\":\"ivan\"},{\"key\":\"password\",\"name\":\"Password\",\"value\":\"p@ss\",\"type\":\"secret\"}]}";

    private long _now = 1_800_000_000_000;
    private readonly IdentityKeys _server = Identity.DeriveIdentityKeys(Identity.GenerateMnemonic());
    private readonly List<SaveStateEvent> _events = new();
    private readonly SkSave _sk;
    private readonly FakeSaveApp _app;
    private readonly string _owner = SkDataRequest.OwnerKey("session-token-a");
    private readonly string _stranger = SkDataRequest.OwnerKey("session-token-b");
    private static readonly long TtlMs = (long)SkLogin.DefaultSidTtl.TotalMilliseconds;

    public SaveTests()
    {
        _sk = Service();
        _app = new FakeSaveApp(_server.Address);
    }

    private SkSave Service(ISaveStore? store = null, IdentityKeys? identity = null, string site = Target) => new(new SkSaveOptions
    {
        Identity = identity ?? _server,
        Site = site,
        Store = store,
        Now = () => _now,
        OnState = change =>
        {
            lock (_events) _events.Add(change);
            return Task.CompletedTask;
        },
    });

    private static async Task<LoginException> FailsWith(Func<Task> action, int status, string? code = null)
    {
        var e = await Assert.ThrowsAsync<LoginException>(action);
        Assert.Equal(status, e.Status);
        if (code is not null) Assert.Equal(code, e.Code);
        return e;
    }

    /// <summary>Steps 1-2 on behalf of the app: the code from the challenge.</summary>
    private async Task<string> Challenge(string sid, FakeSaveApp? from = null, SkSave? sk = null)
    {
        from ??= _app;
        var first = Assert.IsType<SaveReply.Challenge>(await (sk ?? _sk).HandleEnvelopeAsync(from.Request(sid)));
        var code = from.Open(first.Armored, "sk-save-challenge", sid).Text.Trim();
        Assert.Matches(@"^\d{6}$", code);
        return code;
    }

    private static string? Answer(string packet, string site)
    {
        try
        {
            SavePacket.Check(packet, site);
            return null;
        }
        catch (SavePacketException e)
        {
            return e.Code;
        }
    }

    private static string? Text(JsonElement e, string name) => e.TryGetProperty(name, out var value) ? value.GetString() : null;

    // --- the packet check ---

    public static IEnumerable<object[]> Packets(string list) =>
        (list == "edge" ? Edge : Vectors).GetProperty("packets").EnumerateArray().Select((vector, i) => new object[] { list, i, vector.GetProperty("note").GetString()! });

    [Theory]
    [MemberData(nameof(Packets), "vectors")]
    [MemberData(nameof(Packets), "edge")]
    public void ChecksThePacketByTheRulesOfTheApp(string list, int index, string note)
    {
        var from = list == "edge" ? Edge : Vectors;
        var vector = from.GetProperty("packets")[index];
        var answer = Answer(vector.GetProperty("packet").GetString()!, Text(vector, "site") ?? from.GetProperty("site").GetString()!);
        // net of the edge list: this library refuses a packet the app accepts.
        var expected = Text(vector, "net") ?? Text(vector, "error");
        Assert.True(expected == answer, $"{note}: expected {expected ?? "accept"}, got {answer ?? "accept"}");
    }

    [Fact]
    public void RunsAllThePacketsOfTheVectors()
    {
        Assert.Equal(70, Vectors.GetProperty("packets").GetArrayLength());
        Assert.Contains(Vectors.GetProperty("packets").EnumerateArray(), v => Text(v, "error") == SavePacketCode.BadVersion);
        Assert.Contains(Vectors.GetProperty("packets").EnumerateArray(), v => Text(v, "error") == SavePacketCode.ForeignSite);
        Assert.Contains(Vectors.GetProperty("packets").EnumerateArray(), v => Text(v, "error") is null);
    }

    [Fact]
    public void ThisLibraryIsStricterThanTheAppOnlyWhereTheAppAccepts()
    {
        // A packet the app would refuse must never get a sid; the other way round costs only a message to the
        // developer of the service. The list says where a library is stricter than the app: net for this one,
        // node for the Node library. Wherever the Node library refuses, this one refuses too.
        var packets = Edge.GetProperty("packets").EnumerateArray().ToList();
        var stricter = packets.Where(v => Text(v, "net") is not null).ToList();
        Assert.NotEmpty(stricter);
        foreach (var vector in stricter) Assert.True(Text(vector, "error") is null, vector.GetProperty("note").GetString());
        foreach (var vector in packets.Where(v => Text(v, "node") is not null))
            Assert.True(Text(vector, "net") == Text(vector, "node"), vector.GetProperty("note").GetString());
    }

    [Fact]
    public void RefusesAStringThatIsNotUtf16AsAPacketAndNotAsACrash()
    {
        var half = "{\"v\":1,\"records\":[{\"type\":\"a\",\"typeName\":\"T\",\"fields\":[{\"name\":\"N\",\"value\":\"\ud83d\"}]}]}";
        Assert.Equal(SavePacketCode.BadPacket, Answer(half, Target));
        // The same inside a member the rules do not read, and in the name of a member.
        Assert.Equal(SavePacketCode.BadPacket, Answer("{\"v\":1,\"records\":[],\"x\":\"\\udc00\"}", Target));
        Assert.Contains(Answer("{\"\\ud83d\":1,\"v\":1,\"records\":[" + GiftCardJson + "]}", Target), new[] { null, SavePacketCode.BadPacket });
    }

    [Fact]
    public void TheEnvelopesOfTheVectorsCarryTheMetaThisLibraryWritesAndOpenWithItsCryptography()
    {
        var exchange = Vectors.GetProperty("exchange");
        var (site, sid) = (exchange.GetProperty("site").GetString()!, exchange.GetProperty("sid").GetString()!);
        var (challenge, packet) = (exchange.GetProperty("challenge"), exchange.GetProperty("packet"));
        Assert.Equal(challenge.GetProperty("meta").GetString(), SkSave.SaveMeta(site, "sk-save-challenge", sid, challenge: Context.ChallengeV2));
        Assert.Equal(packet.GetProperty("meta").GetString(), SkSave.SaveMeta(site, "sk-save", sid));
        SavePacket.Check(packet.GetProperty("text").GetString()!, site);

        // What the generator sealed for the app opens with the app's key, from the server of the vectors.
        var appKey = Convert.FromHexString(exchange.GetProperty("app_x25519_private_hex").GetString()!);
        foreach (var envelope in new[] { challenge, packet })
        {
            var armor = envelope.GetProperty("armor").GetString()!;
            var content = Envelope.Decrypt(appKey, armor);
            Assert.Equal(envelope.GetProperty("text").GetString(), content.Text);
            Assert.Equal(envelope.GetProperty("meta").GetString(), content.Meta);
            Assert.Equal(exchange.GetProperty("server_address").GetString(), Envelope.SenderAddress(armor));
        }
        Assert.Equal(challenge.GetProperty("code").GetString(), JsonDocument.Parse(challenge.GetProperty("text").GetString()!).RootElement.GetProperty("code").GetString());
    }

    [Fact]
    public void WritesThePacketTextForRecordsAndRefusesWithAMessageForTheDeveloper()
    {
        Assert.Equal("{\"v\":1,\"records\":[" + GiftCardJson + "," + PasswordJson + "]}", SavePacket.Text(new[] { GiftCard, Password }, Target));
        // Text in any script goes as it is: the limits count its bytes, not escapes.
        var cyrillic = new SaveRecord { Type = "text-note", TypeName = "Заметка", Fields = new[] { new SaveField { Key = "text", Name = "Текст", Value = "Привет \"мир\" 😀 <b>" } } };
        Assert.Equal("{\"v\":1,\"records\":[{\"type\":\"text-note\",\"typeName\":\"Заметка\",\"fields\":[{\"key\":\"text\",\"name\":\"Текст\",\"value\":\"Привет \\\"мир\\\" 😀 <b>\"}]}]}", SavePacket.Text(new[] { cyrillic }, Target));

        // A backslash followed by what looks like an escape stays what it is.
        var slashes = new SaveRecord { Type = "text-note", TypeName = "Note", Fields = new[] { new SaveField { Key = "text", Name = "Text", Value = "\\uD83D\\uDE00 😀\\" } } };
        var written = SavePacket.Text(new[] { slashes }, Target);
        Assert.EndsWith("\"value\":\"\\\\uD83D\\\\uDE00 😀\\\\\"}]}]}", written);
        Assert.Equal(slashes.Fields[0].Value, JsonDocument.Parse(written).RootElement.GetProperty("records")[0].GetProperty("fields")[0].GetProperty("value").GetString());

        var empty = Assert.Throws<SavePacketException>(() => SavePacket.Text(new[] { new SaveRecord { Type = GiftCard.Type, TypeName = " ", Fields = GiftCard.Fields } }, Target));
        Assert.Equal(SavePacketCode.BadPacket, empty.Code);
        Assert.Matches(@"bad-packet.*records\[0\]\.typeName is empty", empty.Message);
        var foreign = new SaveRecord { Type = Password.Type, TypeName = Password.TypeName, Fields = Password.Fields.Append(new SaveField { Key = "site", Name = "Site", Value = "other.example" }).ToList() };
        Assert.Equal(SavePacketCode.ForeignSite, Assert.Throws<SavePacketException>(() => SavePacket.Text(new[] { foreign }, Target)).Code);
        Assert.Throws<SavePacketException>(() => SavePacket.Text(Enumerable.Repeat(GiftCard, SaveLimits.Records + 1), Target));
        Assert.Throws<SavePacketException>(() => SavePacket.Text(Array.Empty<SaveRecord>(), Target));

        // The copy mark is written only when it is set: a field without it has no such member.
        Assert.DoesNotContain("\"copy\"", SavePacket.Text(new[] { Password }, Target));
        Assert.Equal(new[] { "login-password", "totp", "text-note", "links" }, SavePacket.KnownTypes);
    }

    // --- envelopes recorded by the app's own code ---

    [Fact]
    public async Task ReadsTheEnvelopesTheAppWritesAndWalksTheExchangeWithThem()
    {
        // The fixture holds the four envelopes of one exchange, sealed by the app (the "reader" identity of
        // the file) for the fixture's server (its "sender" identity) with a fixed sid and code. A store that starts with the
        // entry of that request lets the core take them in order.
        var fixtures = Load("app_fixtures.json");
        var server = Identity.DeriveIdentityKeys(fixtures.GetProperty("sender").GetProperty("mnemonic").EnumerateArray().Select(w => w.GetString()!).ToArray());
        Assert.Equal(App.GetProperty("server_address").GetString(), server.Address);
        Assert.Equal(App.GetProperty("app_address").GetString(), fixtures.GetProperty("reader").GetProperty("address").GetString());
        var (site, sid, address) = (App.GetProperty("site").GetString()!, App.GetProperty("sid").GetString()!, App.GetProperty("app_address").GetString()!);
        var code = App.GetProperty("claim").GetProperty("meta").GetProperty("data").GetProperty("code").GetString()!;
        var packet = App.GetProperty("packet").GetString()!;
        SavePacket.Check(packet, site);

        // Each envelope opens, comes from the app's address and carries the meta the fixture names.
        foreach (var step in new[] { "request", "claim", "done", "cancel" })
        {
            var armored = App.GetProperty(step).GetProperty("armored").GetString()!;
            var content = Envelope.Decrypt(server.X25519Private, armored);
            Assert.Equal(address, Envelope.SenderAddress(armored));
            Assert.Equal(string.Empty, content.Text);
            Assert.Equal(JsonSerializer.Serialize(App.GetProperty(step).GetProperty("meta")), JsonSerializer.Serialize(JsonDocument.Parse(content.Meta!).RootElement));
        }
        // The app writes the meta the way this library does: the fake app of these tests stands for it.
        Assert.Equal(
            JsonSerializer.Serialize(App.GetProperty("claim").GetProperty("meta")),
            SkSave.SaveMeta(site, "sk-save-claim", sid, code));
        Assert.Equal(
            JsonSerializer.Serialize(App.GetProperty("done").GetProperty("meta")),
            SkSave.SaveMeta(site, "sk-save-done", sid, saved: App.GetProperty("done").GetProperty("meta").GetProperty("data").GetProperty("saved").GetInt32()));

        async Task<(SkSave Sk, JsonSaveStore Store)> Seeded(SaveState state)
        {
            var store = new JsonSaveStore();
            await store.SetAsync(new SavePending
            {
                Sid = sid, Owner = _owner, CreatedAt = _now, ExpiresAt = _now + TtlMs, State = state, Packet = packet, Count = 1, Address = address,
                Sender = state == SaveState.New ? null : address, Code = state == SaveState.New ? null : code,
            }, TimeSpan.FromMinutes(5));
            return (Service(store, server, site), store);
        }

        // sk-save-request of the app: the challenge comes back sealed for the app's address.
        var (fresh, _) = await Seeded(SaveState.New);
        Assert.IsType<SaveReply.Challenge>(await fresh.HandleEnvelopeAsync(App.GetProperty("request").GetProperty("armored").GetString()!));
        Assert.Equal("challenged", (await fresh.PollAsync(sid, _owner)).State);

        // sk-save-claim with the code, then sk-save-done with the count.
        var (sk, store) = await Seeded(SaveState.Challenged);
        var handed = Assert.IsType<SaveReply.Packet>(await sk.HandleEnvelopeAsync(App.GetProperty("claim").GetProperty("armored").GetString()!));
        Assert.Equal(address, handed.Address);
        Assert.Null((await store.GetAsync(sid))!.Packet);
        Assert.Equal(new SaveReply.Saved(address, 1), await sk.HandleEnvelopeAsync(App.GetProperty("done").GetProperty("armored").GetString()!));
        Assert.Equal(new SavePoll("saved", Sender: address, Saved: 1), await sk.PollAsync(sid, _owner));

        // sk-save-cancel instead of the claim.
        var (other, _) = await Seeded(SaveState.Challenged);
        Assert.IsType<SaveReply.Cancelled>(await other.HandleEnvelopeAsync(App.GetProperty("cancel").GetProperty("armored").GetString()!));
        Assert.Equal(new SavePoll("cancelled"), await other.PollAsync(sid, _owner));
    }

    // --- bound to an address ---

    [Fact]
    public async Task IssuesALinkTheAppCanParseAndNoSidForAPacketTheAppWouldRefuse()
    {
        var init = await _sk.InitAsync(new[] { GiftCard }, _owner, address: _app.Keys.Address);
        Assert.Equal($"https://secretkeeper.net/save?v=1&sid={init.Sid}&site={Target}&address={_server.Address}", init.PayloadUrl);
        Assert.Equal(init.PayloadUrl.Replace("https://secretkeeper.net/save", "sk://save"), init.SchemeUrl);
        Assert.Equal((1, true, TtlMs, _now + TtlMs, TtlMs), (init.Count, init.Bound, init.TtlMs, init.ExpiresAt, init.ExpiresInMs));
        var store = new JsonSaveStore();
        await Assert.ThrowsAsync<SavePacketException>(() => Service(store).InitAsync(new[] { new SaveRecord { Type = GiftCard.Type, TypeName = GiftCard.TypeName, Fields = Array.Empty<SaveField>() } }, _owner));
        Assert.Equal(0, store.Count);
    }

    [Fact]
    public async Task HandsThePacketToTheBoundAddressAtOnceAndLearnsTheOutcome()
    {
        var init = await _sk.InitAsync(new[] { GiftCard, Password }, _owner, address: _app.Keys.Address);
        var sid = init.Sid;
        Assert.Equal(new SavePoll("new", ExpiresInMs: TtlMs), await _sk.PollAsync(sid, _owner));
        var code = await Challenge(sid);
        Assert.Equal("challenged", (await _sk.PollAsync(sid, _owner)).State);

        var reply = Assert.IsType<SaveReply.Packet>(await _sk.HandleEnvelopeAsync(_app.Claim(sid, code)));
        Assert.Equal(_app.Keys.Address, reply.Address);
        var (text, data) = _app.Open(reply.Armored, "sk-save", sid);
        Assert.Equal(JsonSerializer.Serialize(new Dictionary<string, object> { ["target"] = Target, ["v"] = SkLogin.Version, ["sid"] = sid }), data.GetRawText());
        Assert.Equal("{\"v\":1,\"records\":[" + GiftCardJson + "," + PasswordJson + "]}", text);
        Assert.Equal(new SavePoll("delivered", Sender: _app.Keys.Address), await _sk.PollAsync(sid, _owner));

        // The packet goes out once.
        await FailsWith(() => _sk.HandleEnvelopeAsync(_app.Claim(sid, code)), 409, RefusalCode.InProgress);

        Assert.Equal(new SaveReply.Saved(_app.Keys.Address, 2), await _sk.HandleEnvelopeAsync(_app.Done(sid, 2)));
        Assert.Equal(new SavePoll("saved", Sender: _app.Keys.Address, Saved: 2), await _sk.PollAsync(sid, _owner));
        Assert.Equal(new[] { new SaveStateEvent(sid, "challenged", _owner), new SaveStateEvent(sid, "delivered", _owner), new SaveStateEvent(sid, "saved", _owner) }, _events);
    }

    [Fact]
    public async Task AnotherProfileIsRefusedAndDoesNotTakeTheRequest()
    {
        var other = new FakeSaveApp(_server.Address);
        var init = await _sk.InitAsync(new[] { GiftCard }, _owner, address: _app.Keys.Address);
        var refusal = await FailsWith(() => _sk.HandleEnvelopeAsync(other.Request(init.Sid), Lang.En), 403, RefusalCode.AccessDenied);
        Assert.Equal(Messages.En.SaveOtherProfile, refusal.Message);
        Assert.Equal(Messages.Ru.SaveOtherProfile, (await FailsWith(() => _sk.HandleEnvelopeAsync(other.Request(init.Sid), Lang.Ru), 403)).Message);
        Assert.Equal("new", (await _sk.PollAsync(init.Sid, _owner)).State);
        // The right app still gets through.
        var code = await Challenge(init.Sid);
        Assert.IsType<SaveReply.Packet>(await _sk.HandleEnvelopeAsync(_app.Claim(init.Sid, code)));
    }

    [Fact]
    public async Task ChallengeV2CarriesTheCodeAndTheLinesOfTheService()
    {
        var init = await _sk.InitAsync(new[] { GiftCard }, _owner, new RequestContext("203.0.113.7", "Mozilla/5.0 (Macintosh; Intel Mac OS X 10_15_7) Chrome/140.0"),
            _app.Keys.Address, new[] { new ContextItem("Order", "#17") });
        var first = Assert.IsType<SaveReply.Challenge>(await _sk.HandleEnvelopeAsync(_app.Request(init.Sid, Context.ChallengeV2), Lang.En));
        var (text, data) = _app.Open(first.Armored, "sk-save-challenge", init.Sid);
        Assert.Equal(Context.ChallengeV2, data.GetProperty("challenge").GetInt32());
        var body = JsonDocument.Parse(text).RootElement;
        Assert.Matches(@"^\d+$", body.GetProperty("code").GetString());
        var items = body.GetProperty("items").EnumerateArray().Select(i => (i.GetProperty("name").GetString()!, i.GetProperty("value").GetString()!)).ToList();
        Assert.Equal(new[] { ("Order", "#17"), ("IP address", "203.0.113.7"), ("Browser", "Chrome, macOS") }, items);
    }

    [Fact]
    public async Task ACancelInTheAppAfterThePacketArrivedEndsTheRequest()
    {
        var init = await _sk.InitAsync(new[] { GiftCard }, _owner, address: _app.Keys.Address);
        var code = await Challenge(init.Sid);
        await _sk.HandleEnvelopeAsync(_app.Claim(init.Sid, code));
        Assert.IsType<SaveReply.Cancelled>(await _sk.HandleEnvelopeAsync(_app.Cancel(init.Sid)));
        Assert.Equal(new SavePoll("cancelled"), await _sk.PollAsync(init.Sid, _owner));
        await FailsWith(() => _sk.HandleEnvelopeAsync(_app.Done(init.Sid, 1)), 409, RefusalCode.InProgress);
    }

    [Theory]
    [InlineData("\"all\"", 2)]
    [InlineData("-1", 2)]
    [InlineData("1.5", 2)]
    [InlineData("null", 2)]
    [InlineData("1e30", 2)]
    [InlineData("1.0", 1)]
    [InlineData("0", 0)]
    public async Task DoneWithoutACountMeansTheWholePacket(string saved, int expected)
    {
        var init = await _sk.InitAsync(new[] { GiftCard, Password }, _owner, address: _app.Keys.Address);
        await _sk.HandleEnvelopeAsync(_app.Claim(init.Sid, await Challenge(init.Sid)));
        var done = _app.Raw("sk-save-done", new() { ["sid"] = init.Sid, ["saved"] = JsonDocument.Parse(saved).RootElement });
        Assert.Equal(new SaveReply.Saved(_app.Keys.Address, expected), await _sk.HandleEnvelopeAsync(done));
        var none = await _sk.InitAsync(new[] { GiftCard, Password }, _owner, address: _app.Keys.Address);
        await _sk.HandleEnvelopeAsync(_app.Claim(none.Sid, await Challenge(none.Sid)));
        Assert.Equal(new SaveReply.Saved(_app.Keys.Address, 2), await _sk.HandleEnvelopeAsync(_app.Done(none.Sid)));
    }

    // --- with a confirmation on the page ---

    [Fact]
    public async Task ThePageShowsTheCodeAndHandOverLetsTheNextClaimTakeThePacket()
    {
        var init = await _sk.InitAsync(new[] { GiftCard }, _owner);
        var sid = init.Sid;
        Assert.False(init.Bound);
        var code = await Challenge(sid);

        Assert.IsType<SaveReply.Waiting>(await _sk.HandleEnvelopeAsync(_app.Claim(sid, code)));
        Assert.Equal(new SavePoll("waiting", ExpiresInMs: TtlMs, Code: code, Sender: _app.Keys.Address), await _sk.PollAsync(sid, _owner));
        // The app repeats the same claim: still waiting, nothing changes.
        _now += 2000;
        Assert.IsType<SaveReply.Waiting>(await _sk.HandleEnvelopeAsync(_app.Claim(sid, code)));
        Assert.Equal(new SavePoll("waiting", ExpiresInMs: TtlMs - 2000, Code: code, Sender: _app.Keys.Address), await _sk.PollAsync(sid, _owner));

        // Only the session that opened the request confirms it.
        await FailsWith(() => _sk.ApproveAsync(sid, _stranger), 404, RefusalCode.SidExpired);
        Assert.Equal(new SavePoll("expired"), await _sk.PollAsync(sid, _stranger));
        await _sk.ApproveAsync(sid, _owner);
        Assert.Equal(new SavePoll("approved", ExpiresInMs: TtlMs), await _sk.PollAsync(sid, _owner));
        await FailsWith(() => _sk.ApproveAsync(sid, _owner), 409, RefusalCode.InProgress);

        var reply = Assert.IsType<SaveReply.Packet>(await _sk.HandleEnvelopeAsync(_app.Claim(sid, code)));
        Assert.Equal("{\"v\":1,\"records\":[" + GiftCardJson + "]}", _app.Open(reply.Armored, "sk-save", sid).Text);
        await _sk.HandleEnvelopeAsync(_app.Done(sid, 1));
        Assert.Equal(new[] { "challenged", "waiting", "approved", "delivered", "saved" }, _events.Select(e => e.State));
    }

    [Fact]
    public async Task ARepeatedClaimWritesNothingWhileThePageHasNotAnswered()
    {
        var store = new JsonSaveStore();
        var sk = Service(store);
        var init = await sk.InitAsync(new[] { GiftCard }, _owner);
        var code = await Challenge(init.Sid, sk: sk);
        await sk.HandleEnvelopeAsync(_app.Claim(init.Sid, code));
        var rev = (await store.GetAsync(init.Sid))!.Rev;
        for (var i = 0; i < 3; i++) Assert.IsType<SaveReply.Waiting>(await sk.HandleEnvelopeAsync(_app.Claim(init.Sid, code)));
        Assert.Equal(rev, (await store.GetAsync(init.Sid))!.Rev);
        // A repeat with a wrong code is still counted.
        await FailsWith(() => sk.HandleEnvelopeAsync(_app.Claim(init.Sid, code == "000000" ? "000001" : "000000")), 400, RefusalCode.CodeInvalid);
        Assert.Equal(1, (await store.GetAsync(init.Sid))!.CodeAttempts);
    }

    [Fact]
    public async Task NothingToConfirmBeforeTheAppReturnedTheCode()
    {
        var init = await _sk.InitAsync(new[] { GiftCard }, _owner);
        await FailsWith(() => _sk.ApproveAsync(init.Sid, _owner), 409, RefusalCode.InProgress);
        await Challenge(init.Sid);
        await FailsWith(() => _sk.ApproveAsync(init.Sid, _owner), 409, RefusalCode.InProgress);
    }

    [Fact]
    public async Task DeclineOnThePageTheAppThatWaitsGetsTheRefusalThePacketIsGone()
    {
        var store = new JsonSaveStore();
        var sk = Service(store);
        var init = await sk.InitAsync(new[] { GiftCard }, _owner);
        var code = await Challenge(init.Sid, sk: sk);
        await sk.HandleEnvelopeAsync(_app.Claim(init.Sid, code));
        await FailsWith(() => sk.DeclineAsync(init.Sid, _stranger), 404, RefusalCode.SidExpired);
        await sk.DeclineAsync(init.Sid, _owner);
        Assert.Equal(new SavePoll("declined"), await sk.PollAsync(init.Sid, _owner));
        var left = (await store.GetAsync(init.Sid))!;
        Assert.Null(left.Packet);
        Assert.Null(left.Code);
        var refusal = await FailsWith(() => sk.HandleEnvelopeAsync(_app.Claim(init.Sid, code), Lang.En), 403, RefusalCode.Declined);
        Assert.Equal(Messages.En.SaveDeclined, refusal.Message);
        Assert.Equal(Messages.Ru.SaveDeclined, (await FailsWith(() => sk.HandleEnvelopeAsync(_app.Claim(init.Sid, code), Lang.Ru), 403)).Message);
        await FailsWith(() => sk.ApproveAsync(init.Sid, _owner), 409, RefusalCode.InProgress);
        await FailsWith(() => sk.DeclineAsync(init.Sid, _owner), 409, RefusalCode.InProgress);
    }

    [Fact]
    public async Task ARequestDeclinedBeforeTheScanIsClosedForTheApp()
    {
        var init = await _sk.InitAsync(new[] { GiftCard }, _owner);
        await _sk.DeclineAsync(init.Sid, _owner);
        await FailsWith(() => _sk.HandleEnvelopeAsync(_app.Request(init.Sid)), 409, RefusalCode.InProgress);
    }

    [Fact]
    public async Task ACancelInTheAppWhileThePageShowsTheCode()
    {
        var init = await _sk.InitAsync(new[] { GiftCard }, _owner);
        var code = await Challenge(init.Sid);
        await _sk.HandleEnvelopeAsync(_app.Claim(init.Sid, code));
        Assert.IsType<SaveReply.Cancelled>(await _sk.HandleEnvelopeAsync(_app.Cancel(init.Sid)));
        Assert.Equal(new SavePoll("cancelled"), await _sk.PollAsync(init.Sid, _owner));
        await FailsWith(() => _sk.ApproveAsync(init.Sid, _owner), 409, RefusalCode.InProgress);
    }

    [Fact]
    public async Task AWrongCodeDoesNotReachThePageTheAttemptsAreLimited()
    {
        var init = await _sk.InitAsync(new[] { GiftCard }, _owner);
        var code = await Challenge(init.Sid);
        var wrong = code == "000000" ? "000001" : "000000";
        for (var i = 1; i < SkLogin.MaxCodeAttempts; i++)
            await FailsWith(() => _sk.HandleEnvelopeAsync(_app.Claim(init.Sid, wrong)), 400, RefusalCode.CodeInvalid);
        Assert.Equal("challenged", (await _sk.PollAsync(init.Sid, _owner)).State);
        await FailsWith(() => _sk.HandleEnvelopeAsync(_app.Claim(init.Sid, wrong)), 410, RefusalCode.CodeInvalid);
        Assert.Equal("expired", (await _sk.PollAsync(init.Sid, _owner)).State);
    }

    [Fact]
    public async Task OnlyTheAddressThatMadeTheRequestClaimsFinishesOrCancelsIt()
    {
        var other = new FakeSaveApp(_server.Address);
        var init = await _sk.InitAsync(new[] { GiftCard }, _owner);
        var sid = init.Sid;
        var code = await Challenge(sid);
        await FailsWith(() => _sk.HandleEnvelopeAsync(other.Request(sid)), 409, RefusalCode.InProgress);
        await FailsWith(() => _sk.HandleEnvelopeAsync(other.Claim(sid, code)), 409, RefusalCode.InProgress);
        await FailsWith(() => _sk.HandleEnvelopeAsync(other.Cancel(sid)), 409, RefusalCode.InProgress);
        await _sk.HandleEnvelopeAsync(_app.Claim(sid, code));
        await _sk.ApproveAsync(sid, _owner);
        await FailsWith(() => _sk.HandleEnvelopeAsync(other.Claim(sid, code)), 409, RefusalCode.InProgress);
        await _sk.HandleEnvelopeAsync(_app.Claim(sid, code));
        await FailsWith(() => _sk.HandleEnvelopeAsync(other.Done(sid, 1)), 409, RefusalCode.InProgress);
    }

    // --- lifetime and refusals ---

    [Fact]
    public async Task ExpiresWithoutTheAppAndRestartsWithEveryStep()
    {
        var init = await _sk.InitAsync(new[] { GiftCard }, _owner);
        _now += TtlMs - 1000;
        var code = await Challenge(init.Sid);
        _now += TtlMs - 1000;
        Assert.IsType<SaveReply.Waiting>(await _sk.HandleEnvelopeAsync(_app.Claim(init.Sid, code)));
        _now += TtlMs + 1;
        Assert.Equal("expired", (await _sk.PollAsync(init.Sid, _owner)).State);
        await FailsWith(() => _sk.HandleEnvelopeAsync(_app.Claim(init.Sid, code)), 404, RefusalCode.SidExpired);
        await FailsWith(() => _sk.ApproveAsync(init.Sid, _owner), 404, RefusalCode.SidExpired);
        await FailsWith(() => _sk.DeclineAsync(init.Sid, _owner), 404, RefusalCode.SidExpired);
    }

    [Fact]
    public async Task RefusesWhatIsNotAnEnvelopeOfThisService()
    {
        var init = await _sk.InitAsync(new[] { GiftCard }, _owner);
        await FailsWith(() => _sk.HandleEnvelopeAsync("hello"), 400, RefusalCode.BadEnvelope);
        var elsewhere = Identity.DeriveIdentityKeys(Identity.GenerateMnemonic());
        var foreign = Envelope.Encrypt(_app.Keys, elsewhere.Address, string.Empty, SkSave.SaveMeta(Target, "sk-save-request", init.Sid));
        await FailsWith(() => _sk.HandleEnvelopeAsync(foreign), 400, RefusalCode.BadEnvelope);
        var otherTarget = new FakeSaveApp(_server.Address, "other.example");
        await FailsWith(() => _sk.HandleEnvelopeAsync(otherTarget.Request(init.Sid)), 400, RefusalCode.BadMeta);
        await FailsWith(() => _sk.HandleEnvelopeAsync(_app.Raw("sk-login", new() { ["sid"] = init.Sid })), 400, RefusalCode.BadMeta);
        await FailsWith(() => _sk.HandleEnvelopeAsync(_app.Request("no-such-sid")), 404, RefusalCode.SidExpired);
        Assert.Equal("new", (await _sk.PollAsync(init.Sid, _owner)).State);
    }

    [Fact]
    public async Task AFailingHookFailsNothingAndTheEventsCarryNeitherThePacketNorTheCode()
    {
        var seen = new List<SaveStateEvent>();
        var sk = new SkSave(new SkSaveOptions
        {
            Identity = _server,
            Site = Target,
            Now = () => _now,
            OnState = change =>
            {
                seen.Add(change);
                throw new InvalidOperationException("the bus is down");
            },
        });
        var init = await sk.InitAsync(new[] { GiftCard }, _owner);
        var code = await Challenge(init.Sid, sk: sk);
        await sk.HandleEnvelopeAsync(_app.Claim(init.Sid, code));
        await sk.DeclineAsync(init.Sid, _owner);
        Assert.Equal(new[] { "challenged", "waiting", "declined" }, seen.Select(e => e.State));
        var told = JsonSerializer.Serialize(seen);
        Assert.DoesNotContain("7QX9", told);
        Assert.DoesNotContain(code, told);
    }

    // --- several replicas over one store ---

    [Fact]
    public async Task WorksThroughAJsonRoundTrippingStoreAndWipesThePacketWhenItIsHandedOver()
    {
        var store = new JsonSaveStore();
        var sk = Service(store);
        var init = await sk.InitAsync(new[] { GiftCard }, _owner, new RequestContext("1.2.3.4", "UA", "macOS"), _app.Keys.Address, new[] { new ContextItem("Order", "#17") });
        Assert.Contains("7QX9", (await store.GetAsync(init.Sid))!.Packet);
        var code = await Challenge(init.Sid, sk: sk);
        await sk.HandleEnvelopeAsync(_app.Claim(init.Sid, code));
        var delivered = (await store.GetAsync(init.Sid))!;
        Assert.Equal((SaveState.Delivered, null, null), (delivered.State, delivered.Packet, delivered.Code));
        await sk.HandleEnvelopeAsync(_app.Done(init.Sid, 1));
        Assert.Equal(new SavePoll("saved", Sender: _app.Keys.Address, Saved: 1), await sk.PollAsync(init.Sid, _owner));
    }

    [Fact]
    public async Task TwoPhonesScanOneQrOneGetsTheChallenge()
    {
        var sk = Service(new JsonSaveStore());
        var phones = new[] { _app, new FakeSaveApp(_server.Address) };
        var init = await sk.InitAsync(new[] { GiftCard }, _owner);
        var (done, refused) = await Together.Run(2, i => sk.HandleEnvelopeAsync(phones[i].Request(init.Sid)));
        Assert.IsType<SaveReply.Challenge>(Assert.Single(done));
        Assert.Equal(new[] { 409 }, refused);
    }

    [Fact]
    public async Task ThePacketGoesOutOnceHoweverManyClaimsArriveTogether()
    {
        var sk = Service(new JsonSaveStore());
        var init = await sk.InitAsync(new[] { GiftCard }, _owner, address: _app.Keys.Address);
        var code = await Challenge(init.Sid, sk: sk);
        var (done, refused) = await Together.Run(6, _ => sk.HandleEnvelopeAsync(_app.Claim(init.Sid, code)));
        Assert.IsType<SaveReply.Packet>(Assert.Single(done));
        Assert.Equal(Enumerable.Repeat(409, 5), refused);
    }

    [Fact]
    public async Task CountsEveryWrongCodeHoweverManyArriveTogether()
    {
        var sk = Service(new JsonSaveStore());
        var init = await sk.InitAsync(new[] { GiftCard }, _owner);
        var code = await Challenge(init.Sid, sk: sk);
        var wrong = code == "000000" ? "000001" : "000000";
        var (_, refused) = await Together.Run(12, _ => sk.HandleEnvelopeAsync(_app.Claim(init.Sid, wrong)));
        var expected = Enumerable.Repeat(400, SkLogin.MaxCodeAttempts - 1).Concat(Enumerable.Repeat(404, 12 - SkLogin.MaxCodeAttempts)).Append(410).ToList();
        expected.Sort();
        Assert.Equal(expected, refused);
    }

    [Fact]
    public async Task HandOverAndDeclinePressedTogetherOneOfThemWins()
    {
        var sk = Service(new JsonSaveStore());
        var init = await sk.InitAsync(new[] { GiftCard }, _owner);
        var code = await Challenge(init.Sid, sk: sk);
        await sk.HandleEnvelopeAsync(_app.Claim(init.Sid, code));
        var (done, refused) = await Together.Run(2, async i =>
        {
            if (i == 0) await sk.ApproveAsync(init.Sid, _owner);
            else await sk.DeclineAsync(init.Sid, _owner);
            return i;
        });
        var state = (await sk.PollAsync(init.Sid, _owner)).State;
        // Decline after approve is allowed (the request is still open), approve after decline is not.
        Assert.True((done.Count == 2 && state == "declined") || (done.SequenceEqual(new[] { 1 }) && refused.SequenceEqual(new[] { 409 }) && state == "declined"), $"{string.Join(',', done)} / {string.Join(',', refused)} / {state}");
    }
}

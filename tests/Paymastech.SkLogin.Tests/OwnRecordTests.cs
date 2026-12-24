using System.Net;
using System.Text.Json;
using Paymastech.SkLogin.Crypto;

namespace Paymastech.SkLogin.Tests;

/// <summary>A record the site gave to the vault comes back (protocol § 4.6, the service's own type, a draft):
/// a data request whose kind is the type of the record. The vectors are the protocol's (secret_keeper:
/// tools/test_vectors, section request; the app and the Node library run the same file), the envelopes of
/// the last tests are written by the app itself (generate_app_fixtures.dart, section request).</summary>
public class OwnRecordTests
{
    private const string Own = "demo.example:gift-card";

    private static readonly JsonElement Vectors = Load("test_vectors.json").GetProperty("request");
    private static readonly JsonElement Fixtures = Load("app_fixtures.json");
    private static readonly JsonElement App = Fixtures.GetProperty("request");

    private static JsonElement Load(string name) =>
        JsonDocument.Parse(File.ReadAllText(Path.Combine(AppContext.BaseDirectory, "Fixtures", name))).RootElement;

    private long _now = 1_800_000_000_000;
    private readonly IdentityKeys _server = Identity.DeriveIdentityKeys(Identity.GenerateMnemonic());
    private readonly SkDataRequest _sk;
    private readonly FakeDataApp _app;
    private readonly string _owner = SkDataRequest.OwnerKey("session-token-a");
    private readonly string _stranger = SkDataRequest.OwnerKey("session-token-b");

    public OwnRecordTests()
    {
        _sk = new SkDataRequest(new SkDataRequestOptions { Identity = _server, Site = RequestTests.Target, Now = () => _now });
        _app = new FakeDataApp(_server.Address);
    }

    private static string[] Strings(JsonElement list) => list.EnumerateArray().Select(item => item.GetString()!).ToArray();

    /// <summary>A record as the page gets it: the members of the packet, absent ones not written.</summary>
    private static string Canonical(SaveRecord record)
    {
        var json = new Dictionary<string, object> { ["type"] = record.Type, ["typeName"] = record.TypeName };
        if (record.Title is not null) json["title"] = record.Title;
        if (record.Description is not null) json["description"] = record.Description;
        json["fields"] = record.Fields.Select(field =>
        {
            var item = new Dictionary<string, object>();
            if (field.Key is not null) item["key"] = field.Key;
            item["name"] = field.Name;
            item["value"] = field.Value;
            if (field.Type is not null) item["type"] = field.Type;
            return item;
        }).ToList();
        return JsonSerializer.Serialize(json);
    }

    /// <summary>The same for a record of the vectors: members in the order of the packet.</summary>
    private static string Canonical(JsonElement record)
    {
        var fields = record.GetProperty("fields").EnumerateArray().Select(field => new SaveField
        {
            Key = field.TryGetProperty("key", out var key) ? key.GetString() : null,
            Name = field.GetProperty("name").GetString()!,
            Value = field.GetProperty("value").GetString()!,
            Type = field.TryGetProperty("type", out var type) ? type.GetString() : null,
        }).ToList();
        return Canonical(new SaveRecord
        {
            Type = record.GetProperty("type").GetString()!,
            TypeName = record.GetProperty("typeName").GetString()!,
            Title = record.TryGetProperty("title", out var title) ? title.GetString() : null,
            Description = record.TryGetProperty("description", out var description) ? description.GetString() : null,
            Fields = fields,
        });
    }

    private static async Task<LoginException> FailsWith(Func<Task> action, int status, string code)
    {
        var e = await Assert.ThrowsAsync<LoginException>(action);
        Assert.Equal(status, e.Status);
        Assert.Equal(code, e.Code);
        return e;
    }

    private async Task<string> Challenge(string sid, string kind, IEnumerable<string> fields) =>
        _app.CodeFrom(await _sk.HandleEnvelopeAsync(_app.Request(sid, kind, fields)), sid, kind);

    [Fact]
    public void ATypeWithAColonByTheRulesOfThePacket()
    {
        Assert.True(Kinds.IsOwnType(Own));
        foreach (var bad in new[] { "gift-card", "card-details", "", ":gift", "Demo.example:gift", "demo.example:" + new string('t', 100), null })
            Assert.False(Kinds.IsOwnType(bad), bad ?? "null");
    }

    [Fact]
    public void FieldsAreKeyNamesInTheOrderGivenWithoutRepeats()
    {
        Assert.Empty(Kinds.OwnTypeFields()!);
        Assert.Empty(Kinds.OwnTypeFields(Array.Empty<string>())!);
        Assert.Equal(new[] { "code", "number" }, Kinds.OwnTypeFields(new[] { "code", "number", "code" }));
        Assert.Null(Kinds.OwnTypeFields(new[] { "a b" }));
        Assert.Null(Kinds.OwnTypeFields(new[] { new string('k', 61) }));
        Assert.Null(Kinds.OwnTypeFields(Enumerable.Range(0, 31).Select(i => $"k{i}")));
        Assert.Equal(new[] { "code" }, Kinds.RequestSet(Own, new[] { "code" }));
        Assert.Equal(new[] { "pan" }, Kinds.RequestSet(Kinds.CardDetails, new[] { "pan" }));
        Assert.Null(Kinds.RequestSet("gift-card"));
        Assert.Null(Kinds.RequestSet(null));
        // The JSON value a page sends: anything but a list of key names is refused.
        foreach (var asked in new[] { "\"code\"", "null", "[1]", "[\"a b\"]" })
            Assert.Null(Kinds.RequestSet(Own, JsonDocument.Parse(asked).RootElement));
        Assert.Equal(new[] { "code" }, Kinds.RequestSet(Own, JsonDocument.Parse("[\"code\"]").RootElement));
    }

    [Fact]
    public async Task TheLinkCarriesTheOwnTypeAndTheNames()
    {
        var whole = await _sk.InitAsync(Own, _owner);
        Assert.Equal(Own, whole.Kind);
        Assert.Empty(whole.Fields);
        Assert.Equal($"https://secretkeeper.net/request?v=1&sid={whole.Sid}&site={RequestTests.Target}&address={_server.Address}&kind={Own}", whole.PayloadUrl);
        var part = await _sk.InitAsync(Own, _owner, null, new[] { "code", "number", "code" });
        Assert.Equal(new[] { "code", "number" }, part.Fields);
        Assert.EndsWith($"&kind={Own}&fields=code,number", part.PayloadUrl);
        Assert.StartsWith("sk://request?", part.SchemeUrl);
    }

    [Fact]
    public async Task AKindThatIsNeitherADictionaryTypeNorAnOwnTypeThrowsSoDoesABadName()
    {
        Assert.Contains("unknown kind", (await Assert.ThrowsAsync<ArgumentException>(() => _sk.InitAsync("gift-card", _owner))).Message);
        Assert.Contains("fields", (await Assert.ThrowsAsync<ArgumentException>(() => _sk.InitAsync(Own, _owner, null, new[] { "a b" }))).Message);
    }

    [Fact]
    public void TheLinksOfTheVectorsThisLibraryReadsTheSameKindAndSet()
    {
        var checkedLinks = 0;
        foreach (var v in Vectors.GetProperty("links").EnumerateArray())
        {
            if (v.TryGetProperty("unsupported", out var unsupported) && unsupported.GetBoolean()) continue;
            var link = v.GetProperty("link").GetString()!;
            var query = System.Web.HttpUtility.ParseQueryString(link[(link.IndexOf('?') + 1)..]);
            var asked = query["fields"];
            Assert.Equal(Strings(v.GetProperty("fields")), Kinds.RequestSet(query["kind"], string.IsNullOrEmpty(asked) ? null : asked.Split(',')));
            checkedLinks += 1;
        }
        Assert.True(checkedLinks > 0);
    }

    public static IEnumerable<object[]> ServerCases() =>
        Enumerable.Range(0, Vectors.GetProperty("server").GetArrayLength()).Select(i => new object[] { i });

    [Theory]
    [MemberData(nameof(ServerCases))]
    public async Task WhatTheServiceGetsFromTheThirdEnvelope(int index)
    {
        var v = Vectors.GetProperty("server")[index];
        var (kind, fields, text) = (v.GetProperty("kind").GetString()!, Strings(v.GetProperty("fields")), v.GetProperty("text").GetString()!);
        var init = await _sk.InitAsync(kind, _owner, null, fields);
        var code = await Challenge(init.Sid, kind, fields);
        Task<DataReply> Send() => _sk.HandleEnvelopeAsync(_app.Data(init.Sid, kind, code, text, fields));
        if (v.TryGetProperty("error", out var error))
        {
            await FailsWith(Send, 400, error.GetString()!);
            // The code is not burnt: the request still waits for the data.
            Assert.Equal("challenged", (await _sk.PollAsync(init.Sid, _owner)).State);
            return;
        }
        Assert.Equal(new DataReply.Filled(_app.Keys.Address), await Send());
        var poll = await _sk.PollAsync(init.Sid, _owner);
        Assert.Equal("filled", poll.State);
        Assert.Equal(Canonical(v.GetProperty("record")), Canonical(poll.Record!));
        // The same values by key, for the fields that have one.
        Assert.Equal(
            poll.Record!.Fields.Where(field => field.Key is not null).ToDictionary(field => field.Key!, field => field.Value),
            poll.Values!.ToDictionary(pair => pair.Key, pair => pair.Value));
        Assert.Equal(_app.Keys.Address, poll.Sender);
        Assert.False(poll.Masked);
        // Once: the record is wiped with the request.
        Assert.Equal("expired", (await _sk.PollAsync(init.Sid, _owner)).State);
    }

    [Fact]
    public async Task AnotherSessionNeverSeesTheRecord()
    {
        var v = Vectors.GetProperty("server")[0];
        var (kind, text) = (v.GetProperty("kind").GetString()!, v.GetProperty("text").GetString()!);
        var init = await _sk.InitAsync(kind, _owner);
        var code = await Challenge(init.Sid, kind, Array.Empty<string>());
        await _sk.HandleEnvelopeAsync(_app.Data(init.Sid, kind, code, text, Array.Empty<string>()));
        Assert.Equal("expired", (await _sk.PollAsync(init.Sid, _stranger)).State);
        Assert.Equal("filled", (await _sk.PollAsync(init.Sid, _owner)).State);
    }

    [Fact]
    public async Task TheRecordSurvivesAStoreThatKeepsEntriesAsJson()
    {
        var v = Vectors.GetProperty("server")[0];
        var (kind, text) = (v.GetProperty("kind").GetString()!, v.GetProperty("text").GetString()!);
        var sk = new SkDataRequest(new SkDataRequestOptions { Identity = _server, Site = RequestTests.Target, Store = new JsonDataStore(), Now = () => _now });
        var init = await sk.InitAsync(kind, _owner);
        var code = _app.CodeFrom(await sk.HandleEnvelopeAsync(_app.Request(init.Sid, kind, Array.Empty<string>())), init.Sid, kind);
        await sk.HandleEnvelopeAsync(_app.Data(init.Sid, kind, code, text, Array.Empty<string>()));
        var poll = await sk.PollAsync(init.Sid, _owner);
        Assert.Equal(Canonical(v.GetProperty("record")), Canonical(poll.Record!));
    }

    [Fact]
    public async Task ADictionaryKindIsAnsweredByValuesAnOwnTypeByAPacket()
    {
        var packet = Vectors.GetProperty("server")[0].GetProperty("text").GetString()!;
        var card = await _sk.InitAsync(Kinds.CardDetails, _owner);
        var code = _app.CodeFrom(await _sk.HandleEnvelopeAsync(_app.Request(card.Sid, Kinds.CardDetails)), card.Sid, Kinds.CardDetails);
        // A packet as the answer to a dictionary request carries no dictionary key.
        await _sk.HandleEnvelopeAsync(_app.Data(card.Sid, Kinds.CardDetails, code, packet));
        var poll = await _sk.PollAsync(card.Sid, _owner);
        Assert.Equal("filled", poll.State);
        Assert.Empty(poll.Values!);
        Assert.Null(poll.Record);
    }

    /// <summary>The service of the fixtures with a request of the fixtures' sid, issued for <paramref name="kind"/>.</summary>
    private async Task<(SkDataRequest Service, MemoryDataRequestStore Store)> ServiceWithRequest(string kind, IEnumerable<string> fields)
    {
        var server = Identity.DeriveIdentityKeys(Fixtures.GetProperty("sender").GetProperty("mnemonic").EnumerateArray().Select(w => w.GetString()!).ToArray());
        Assert.Equal(App.GetProperty("server_address").GetString(), server.Address);
        var store = new MemoryDataRequestStore(() => _now);
        var service = new SkDataRequest(new SkDataRequestOptions { Identity = server, Site = App.GetProperty("site").GetString(), Store = store, Now = () => _now });
        await store.SetAsync(
            new DataPending
            {
                Sid = App.GetProperty("sid").GetString()!,
                Kind = kind,
                Fields = fields.ToList(),
                Owner = _owner,
                CreatedAt = _now,
                ExpiresAt = _now + (long)SkLogin.DefaultSidTtl.TotalMilliseconds,
                State = DataRequestState.New,
            },
            SkLogin.DefaultSidTtl);
        return (service, store);
    }

    /// <summary>Steps 2-3 with the app's envelopes; the code is the one the app's data envelope carries.</summary>
    private async Task<DataRequestPoll> Exchange(IEnumerable<string> fields, string step1, string step3)
    {
        var sid = App.GetProperty("sid").GetString()!;
        var (service, store) = await ServiceWithRequest(App.GetProperty("kind").GetString()!, fields);
        Assert.IsType<DataReply.Challenge>(await service.HandleEnvelopeAsync(App.GetProperty(step1).GetProperty("armored").GetString()!));
        var entry = (await store.GetAsync(sid))!;
        entry.Code = App.GetProperty("code").GetString();
        Assert.True(await store.SetAsync(entry, SkLogin.DefaultSidTtl, entry.Rev));
        Assert.Equal(new DataReply.Filled(App.GetProperty("app_address").GetString()!), await service.HandleEnvelopeAsync(App.GetProperty(step3).GetProperty("armored").GetString()!));
        return await service.PollAsync(sid, _owner);
    }

    [Fact]
    public async Task TheAppsEnvelopesTheWholeRecordComesBackAsTheRecordTheSiteGave()
    {
        Assert.Empty(App.GetProperty("data").GetProperty("meta").GetProperty("data").GetProperty("fields").EnumerateArray());
        var poll = await Exchange(Array.Empty<string>(), "request", "data");
        Assert.Equal("filled", poll.State);
        // The packet of the save section is what the site handed over.
        var given = JsonDocument.Parse(Fixtures.GetProperty("save").GetProperty("packet").GetString()!).RootElement.GetProperty("records")[0];
        Assert.Equal(Canonical(given), Canonical(poll.Record!));
        // The copy marks of its fields are a display hint for the app and do not come back.
        Assert.Contains(given.GetProperty("fields").EnumerateArray(), field => field.TryGetProperty("copy", out var copy) && copy.GetBoolean());
        Assert.DoesNotContain(poll.Record!.Fields, field => field.Copy);
        Assert.Equal(new Dictionary<string, string> { ["number"] = "4400 1234", ["code"] = "7QX9-2MLD" }, poll.Values!.ToDictionary(pair => pair.Key, pair => pair.Value));
    }

    [Fact]
    public async Task TheAppsEnvelopesWithARequestSetOnlyTheNamedFieldsComeBack()
    {
        var fields = Strings(App.GetProperty("fields"));
        var poll = await Exchange(fields, "request_fields", "data_fields");
        Assert.Equal("filled", poll.State);
        Assert.Equal(new[] { "number", "code" }, poll.Record!.Fields.Select(field => field.Key));
        Assert.Equal(fields.OrderBy(key => key, StringComparer.Ordinal), poll.Values!.Keys.OrderBy(key => key, StringComparer.Ordinal));
    }

    [Fact]
    public async Task TheAppSentTheWholeRecordTheServiceAskedForOneFieldTheSetIsApplied()
    {
        var poll = await Exchange(new[] { "code" }, "request", "data");
        var field = Assert.Single(poll.Record!.Fields);
        Assert.Equal(("code", "7QX9-2MLD", "secret"), (field.Key, field.Value, field.Type));
    }

    [Fact]
    public async Task ARequestIssuedForAnotherTypeRefusesTheAppsRecord()
    {
        var (service, _) = await ServiceWithRequest("shop.example:pass", Array.Empty<string>());
        await FailsWith(() => service.HandleEnvelopeAsync(App.GetProperty("request").GetProperty("armored").GetString()!), 400, RefusalCode.KindMismatch);
    }

    [Fact]
    public async Task OverHttpThePageAsksItsRecordBackAndGetsIt()
    {
        await using var stand = await Stand.StartAsync();
        var packet = Vectors.GetProperty("server")[0].GetProperty("text").GetString()!;
        var kind = Vectors.GetProperty("server")[0].GetProperty("kind").GetString()!;

        async Task<JsonElement> Json(HttpResponseMessage r) => JsonDocument.Parse(await r.Content.ReadAsStringAsync()).RootElement;

        // Neither a dictionary kind nor an own type; a name that is not a field key.
        var badKind = await stand.Page(HttpMethod.Post, "/api/sk/request/init", "session-a", new { kind = "gift-card" });
        Assert.Equal(HttpStatusCode.BadRequest, badKind.StatusCode);
        Assert.Equal("bad-kind", (await Json(badKind)).GetProperty("error").GetString());
        var badFields = await stand.Page(HttpMethod.Post, "/api/sk/request/init", "session-a", new { kind, fields = new[] { "a b" } });
        Assert.Equal(HttpStatusCode.BadRequest, badFields.StatusCode);
        Assert.Equal("bad-fields", (await Json(badFields)).GetProperty("error").GetString());

        var initRes = await stand.Page(HttpMethod.Post, "/api/sk/request/init", "session-a", new { kind, fields = new[] { "code" } });
        Assert.Equal(HttpStatusCode.OK, initRes.StatusCode);
        var init = await Json(initRes);
        var sid = init.GetProperty("sid").GetString()!;
        Assert.Equal(new[] { "code" }, Strings(init.GetProperty("fields")));
        Assert.EndsWith($"&kind={kind}&fields=code", init.GetProperty("payloadUrl").GetString());

        var challengeRes = await stand.Post("/sk/request", stand.Meta("sk-data-request", sid, kind, challenge: 2));
        Assert.Equal(HttpStatusCode.OK, challengeRes.StatusCode);
        var content = Envelope.Decrypt(stand.Phone.X25519Private, await challengeRes.Content.ReadAsStringAsync());
        var code = JsonDocument.Parse(content.Text).RootElement.GetProperty("code").GetString()!;

        // The app sends the whole record: the page asked for one field and gets exactly it.
        var dataRes = await stand.Post("/sk/request", stand.Meta("sk-data", sid, kind, code), packet);
        Assert.Equal(HttpStatusCode.NoContent, dataRes.StatusCode);

        var filled = await Json(await stand.Page(HttpMethod.Get, $"/api/sk/request/status?sid={sid}", "session-a"));
        Assert.Equal("filled", filled.GetProperty("state").GetString());
        var record = filled.GetProperty("record");
        Assert.Equal(kind, record.GetProperty("type").GetString());
        var field = Assert.Single(record.GetProperty("fields").EnumerateArray());
        Assert.Equal("code", field.GetProperty("key").GetString());
        Assert.Equal("secret", field.GetProperty("type").GetString());
        Assert.Equal(new[] { "code" }, filled.GetProperty("values").EnumerateObject().Select(p => p.Name));
        Assert.Equal(field.GetProperty("value").GetString(), filled.GetProperty("values").GetProperty("code").GetString());
        Assert.Equal(stand.Phone.Address, filled.GetProperty("sender").GetString());
        Assert.False(filled.TryGetProperty("masked", out _));
    }
}

using System.Text.Json;
using Paymastech.SkLogin.Crypto;

namespace Paymastech.SkLogin.Tests;

/// <summary>Fake app: sk-data-request, challenge parsing, sk-data with the code in meta and the values as
/// JSON in text (protocol § 4.6). Both of its envelopes declare the request set (fields) as the app read
/// it from the link; the server does not check the declaration.</summary>
internal sealed class FakeDataApp
{
    public IdentityKeys Keys { get; } = Identity.DeriveIdentityKeys(Identity.GenerateMnemonic());
    private readonly string _server;
    private readonly string _target;

    public FakeDataApp(string server, string target = RequestTests.Target)
    {
        _server = server;
        _target = target;
    }

    private string Envelope_(string meta, string text = "") => Envelope.Encrypt(Keys, _server, text, meta);

    /// <summary>The set the app declares for a link without fields: the whole dictionary.</summary>
    private static IEnumerable<string>? Whole(string kind) => Kinds.IsKind(kind) ? Kinds.All[kind] : null;

    public string Request(string sid, string kind, IEnumerable<string>? fields = null, int challenge = Context.ChallengeV1) =>
        Envelope_(SkDataRequest.RequestMeta(_target, "sk-data-request", sid, kind, fields ?? Whole(kind), challenge: challenge));

    /// <summary>A build from before fields: the same envelope, no set in meta.</summary>
    public string OldRequest(string sid, string kind) => Envelope_(SkDataRequest.RequestMeta(_target, "sk-data-request", sid, kind));

    /// <summary>An envelope with meta.data as given: for shapes the app never sends.</summary>
    public string Raw(string type, Dictionary<string, object> data, string text = "")
    {
        var full = new Dictionary<string, object> { ["target"] = _target, ["v"] = SkLogin.Version };
        foreach (var (key, value) in data) full[key] = value;
        return Envelope_(JsonSerializer.Serialize(new Dictionary<string, object> { ["type"] = type, ["data"] = full }), text);
    }

    public (string Text, JsonElement Data) Open(DataReply reply)
    {
        var armored = Assert.IsType<DataReply.Challenge>(reply).Armored;
        Assert.Equal(_server, Envelope.SenderAddress(Envelope.ExtractArmor(armored)));
        var content = Envelope.Decrypt(Keys.X25519Private, armored);
        var meta = JsonDocument.Parse(content.Meta!).RootElement;
        Assert.Equal("sk-data-challenge", meta.GetProperty("type").GetString());
        return (content.Text, meta.GetProperty("data"));
    }

    public string CodeFrom(DataReply reply, string sid, string kind)
    {
        var (text, data) = Open(reply);
        Assert.Equal(
            JsonSerializer.Serialize(new Dictionary<string, object> { ["target"] = _target, ["v"] = SkLogin.Version, ["sid"] = sid, ["kind"] = kind }),
            data.GetRawText());
        Assert.Matches(@"^\d{6}$", text.Trim());
        return text.Trim();
    }

    public string Data(string sid, string kind, string code, object values, IEnumerable<string>? fields = null, bool declare = true) =>
        Envelope_(
            SkDataRequest.RequestMeta(_target, "sk-data", sid, kind, declare ? fields ?? Whole(kind) : null, code),
            values as string ?? JsonSerializer.Serialize(values));

    /// <summary>"Cancel" on the confirmation sheet: meta without kind and fields, as the app sends it.</summary>
    public string Cancel(string sid) => Raw("sk-data-cancel", new() { ["sid"] = sid });
}

public class RequestTests
{
    public const string Target = "demo.example";

    /// <summary>What the app sends for a sample record of each kind: the vault keeps the card's CVV too,
    /// but it is not in the request dictionary.</summary>
    private static readonly Dictionary<string, Dictionary<string, string>> Samples = new()
    {
        [Kinds.LoginPassword] = new() { ["site"] = "example.com", ["login"] = "ivan", ["password"] = "p@ss" },
        [Kinds.CardDetails] = new() { ["holder"] = "IVAN IVANOV", ["pan"] = "4111 1111 1111 1111", ["exp"] = "12/29" },
        [Kinds.PersonalData] = new() { ["name"] = "Ivan Ivanov", ["birthdate"] = "1990-01-31", ["phone"] = "+7 900 000-00-00", ["email"] = "ivan@example.com" },
    };

    private long _now = 1_800_000_000_000;
    private readonly IdentityKeys _server = Identity.DeriveIdentityKeys(Identity.GenerateMnemonic());
    private readonly SkDataRequest _sk;
    private readonly FakeDataApp _app;
    private readonly string _owner = SkDataRequest.OwnerKey("session-token-a");
    private readonly string _stranger = SkDataRequest.OwnerKey("session-token-b");
    private static readonly long TtlMs = (long)SkLogin.DefaultSidTtl.TotalMilliseconds;

    public RequestTests()
    {
        _sk = Service();
        _app = new FakeDataApp(_server.Address);
    }

    private SkDataRequest Service(string? site = Target, string? target = null, IReadOnlyCollection<string>? legacy = null, Describe? describe = null, IDataRequestStore? store = null, bool testMode = false) =>
        new(new SkDataRequestOptions { Identity = _server, Site = site, Target = target, LegacyTargets = legacy, Describe = describe, Store = store, TestMode = testMode, Now = () => _now });

    private static async Task<LoginException> FailsWith(Func<Task> action, int status, string? code = null)
    {
        var e = await Assert.ThrowsAsync<LoginException>(action);
        Assert.Equal(status, e.Status);
        if (code is not null) Assert.Equal(code, e.Code);
        return e;
    }

    /// <summary>Steps 1-2 on behalf of the app: the code from the challenge.</summary>
    private async Task<string> Challenge(string sid, string kind, IEnumerable<string>? fields = null) =>
        _app.CodeFrom(await _sk.HandleEnvelopeAsync(_app.Request(sid, kind, fields)), sid, kind);

    private static System.Collections.Specialized.NameValueCollection Query(string url) => System.Web.HttpUtility.ParseQueryString(new Uri(url).Query);

    [Fact]
    public async Task IssuesPayloadWithKindTheAppCanParse()
    {
        var init = await _sk.InitAsync(Kinds.CardDetails, _owner);
        Assert.Equal("https://secretkeeper.net/request", new Uri(init.PayloadUrl).GetLeftPart(UriPartial.Path));
        var query = Query(init.PayloadUrl);
        Assert.Equal("1", query["v"]);
        Assert.Equal(Target, query["site"]);
        Assert.Equal(_server.Address, query["address"]);
        Assert.Null(query["target"]);
        Assert.Equal(init.Sid, query["sid"]);
        Assert.Equal("card-details", query["kind"]);
        // No fields asked: the link does not name the set, it is the whole dictionary.
        Assert.Null(query["fields"]);
        Assert.Equal(new[] { "holder", "pan", "exp", "billingAddress" }, init.Fields);
        Assert.Equal($"sk://request?{init.PayloadUrl.Split('?')[1]}", init.SchemeUrl);
        Assert.Equal(TtlMs, init.ExpiresAt - _now);
        Assert.Equal(TtlMs, init.TtlMs);
        Assert.Equal(TtlMs, init.ExpiresInMs);
    }

    [Fact]
    public async Task PutsNarrowedSetIntoTheLinkDictionaryOrderLiteralCommas()
    {
        var init = await _sk.InitAsync(Kinds.PersonalData, _owner, null, new[] { "email", "name", "email" });
        Assert.Equal(new[] { "name", "email" }, init.Fields);
        Assert.EndsWith("&kind=personal-data&fields=name,email", init.PayloadUrl);
        Assert.Equal("name,email", Query(init.PayloadUrl)["fields"]);
        Assert.Equal($"sk://request?{init.PayloadUrl.Split('?')[1]}", init.SchemeUrl);
        // The whole dictionary asked by name is still named in the link.
        var all = await _sk.InitAsync(Kinds.LoginPassword, _owner, null, Kinds.All[Kinds.LoginPassword]);
        Assert.Equal("site,login,password", Query(all.PayloadUrl)["fields"]);
    }

    [Fact]
    public async Task RefusesToOpenARequestForAKeyOutsideTheDictionary()
    {
        foreach (var fields in new[] { new[] { "cvv" }, new[] { "pan", "cvv" }, new[] { "name" } })
            Assert.Contains("fields must be a list of keys", (await Assert.ThrowsAsync<ArgumentException>(() => _sk.InitAsync(Kinds.CardDetails, _owner, null, fields))).Message);
        Assert.Contains("unknown kind", (await Assert.ThrowsAsync<ArgumentException>(() => _sk.InitAsync("passport", _owner))).Message);
        Assert.Equal(new[] { "holder", "pan", "exp", "billingAddress" }, Kinds.RequestFields(Kinds.CardDetails));
        Assert.Equal(new[] { "pan", "exp" }, Kinds.RequestFields(Kinds.CardDetails, new[] { "exp", "pan" }));
        Assert.Null(Kinds.RequestFields(Kinds.CardDetails, new[] { "cvv" }));
        // The JSON value a page sends: anything but a list of dictionary keys is refused.
        foreach (var asked in new[] { "[\"cvv\"]", "\"pan\"", "null", "[1]" })
            Assert.Null(Kinds.RequestFields(Kinds.CardDetails, JsonDocument.Parse(asked).RootElement));
        Assert.Equal(new[] { "pan", "exp" }, Kinds.RequestFields(Kinds.CardDetails, JsonDocument.Parse("[\"exp\",\"pan\"]").RootElement));
    }

    [Fact]
    public async Task EmptyListNarrowsNothing()
    {
        Assert.Equal(new[] { "holder", "pan", "exp", "billingAddress" }, Kinds.RequestFields(Kinds.CardDetails, Array.Empty<string>()));
        var init = await _sk.InitAsync(Kinds.CardDetails, _owner, null, Array.Empty<string>());
        Assert.Equal(new[] { "holder", "pan", "exp", "billingAddress" }, init.Fields);
        Assert.Null(Query(init.PayloadUrl)["fields"]);
    }

    [Fact]
    public async Task LegacyTargetsAreAcceptedDuringTheTransition()
    {
        var moved = Service(legacy: new[] { "demo" });
        var init = await moved.InitAsync(Kinds.LoginPassword, _owner);
        var oldApp = new FakeDataApp(_server.Address, "demo");
        Assert.IsType<DataReply.Challenge>(await moved.HandleEnvelopeAsync(oldApp.Request(init.Sid, Kinds.LoginPassword, init.Fields)));
        Assert.Equal("challenged", (await moved.PollAsync(init.Sid, _owner)).State);
    }

    [Fact]
    public async Task EmbeddedTargetPutsTheIdIntoThePayload()
    {
        var embedded = Service(site: null, target: "tetatet");
        Assert.Null(embedded.Site);
        var init = await embedded.InitAsync(Kinds.LoginPassword, _owner);
        var query = Query(init.PayloadUrl);
        Assert.Equal("tetatet", query["target"]);
        Assert.Null(query["site"]);
        Assert.Null(query["address"]);
        Assert.Equal("login-password", query["kind"]);
    }

    [Theory]
    [InlineData(Kinds.LoginPassword)]
    [InlineData(Kinds.CardDetails)]
    [InlineData(Kinds.PersonalData)]
    public async Task FillsAndHandsTheValuesToTheOwnerOnce(string kind)
    {
        var init = await _sk.InitAsync(kind, _owner);
        Assert.Equal("new", (await _sk.PollAsync(init.Sid, _owner)).State);
        var code = await Challenge(init.Sid, kind);
        Assert.Equal("challenged", (await _sk.PollAsync(init.Sid, _owner)).State);

        var reply = Assert.IsType<DataReply.Filled>(await _sk.HandleEnvelopeAsync(_app.Data(init.Sid, kind, code, Samples[kind])));
        Assert.Equal(_app.Keys.Address, reply.Address);

        var filled = await _sk.PollAsync(init.Sid, _owner);
        Assert.Equal("filled", filled.State);
        Assert.Equal(Samples[kind], filled.Values);
        Assert.Equal(_app.Keys.Address, filled.Sender);
        Assert.Equal(_now, filled.FilledAt);
        Assert.Null(filled.ExpiresInMs);
        // The second time the values are gone.
        Assert.Equal("expired", (await _sk.PollAsync(init.Sid, _owner)).State);
    }

    [Fact]
    public async Task TestModeTheLinkAsksForMaskedValuesThePageLearnsThatTheyAreNotReal()
    {
        var stand = Service(testMode: true);
        Assert.True(stand.TestMode);
        var init = await stand.InitAsync(Kinds.CardDetails, _owner, fields: new[] { "pan", "exp" });
        Assert.Equal(
            $"https://secretkeeper.net/request?v=1&sid={init.Sid}&site={Target}&address={_server.Address}&kind=card-details&fields=pan,exp&mode=test",
            init.PayloadUrl);
        Assert.Equal(init.PayloadUrl.Replace("https://secretkeeper.net/request", "sk://request"), init.SchemeUrl);
        Assert.Equal("test", Query((await stand.InitAsync(Kinds.LoginPassword, _owner)).PayloadUrl)["mode"]);

        // The app marks both of its envelopes and sends the values masked.
        Assert.True(JsonDocument.Parse(SkDataRequest.RequestMeta(Target, "sk-data", "s", Kinds.CardDetails, masked: true))
            .RootElement.GetProperty("data").GetProperty("masked").GetBoolean());
        var first = await stand.HandleEnvelopeAsync(_app.Raw("sk-data-request", new() { ["sid"] = init.Sid, ["kind"] = Kinds.CardDetails, ["masked"] = true }));
        var code = _app.CodeFrom(first, init.Sid, Kinds.CardDetails);
        var values = new Dictionary<string, string> { ["pan"] = "41** **** **** **11", ["exp"] = "1*/*9" };
        await stand.HandleEnvelopeAsync(_app.Raw("sk-data", new() { ["sid"] = init.Sid, ["kind"] = Kinds.CardDetails, ["code"] = code, ["masked"] = true }, JsonSerializer.Serialize(values)));
        var filled = await stand.PollAsync(init.Sid, _owner);
        Assert.Equal("filled", filled.State);
        Assert.Equal(values, filled.Values);
        Assert.True(filled.Masked);
    }

    [Fact]
    public async Task WithoutTestModeTheLinkHasNoModeAnAppThatMasksOnItsOwnIsStillReported()
    {
        Assert.False(_sk.TestMode);
        var init = await _sk.InitAsync(Kinds.CardDetails, _owner);
        Assert.Null(Query(init.PayloadUrl)["mode"]);
        // A demo host the app knows: it masks without being asked.
        var code = await Challenge(init.Sid, Kinds.CardDetails);
        await _sk.HandleEnvelopeAsync(_app.Raw("sk-data", new() { ["sid"] = init.Sid, ["kind"] = Kinds.CardDetails, ["code"] = code, ["masked"] = true },
            JsonSerializer.Serialize(new Dictionary<string, string> { ["pan"] = "41** **** **** **11" })));
        Assert.True((await _sk.PollAsync(init.Sid, _owner)).Masked);

        // Only true is the mark; real values carry no key.
        Assert.DoesNotContain("masked", SkDataRequest.RequestMeta(Target, "sk-data", "s", Kinds.CardDetails));
        var next = await _sk.InitAsync(Kinds.CardDetails, _owner);
        var nextCode = await Challenge(next.Sid, Kinds.CardDetails);
        await _sk.HandleEnvelopeAsync(_app.Raw("sk-data", new() { ["sid"] = next.Sid, ["kind"] = Kinds.CardDetails, ["code"] = nextCode, ["masked"] = "yes" },
            JsonSerializer.Serialize(new Dictionary<string, string> { ["pan"] = "4111" })));
        Assert.False((await _sk.PollAsync(next.Sid, _owner)).Masked);
    }

    [Fact]
    public async Task AcceptsAPartialRecord()
    {
        var init = await _sk.InitAsync(Kinds.PersonalData, _owner);
        var code = await Challenge(init.Sid, Kinds.PersonalData);
        await _sk.HandleEnvelopeAsync(_app.Data(init.Sid, Kinds.PersonalData, code, new Dictionary<string, string> { ["name"] = "Ivan" }));
        var filled = await _sk.PollAsync(init.Sid, _owner);
        Assert.Equal("filled", filled.State);
        Assert.Equal(new Dictionary<string, string> { ["name"] = "Ivan" }, filled.Values);
    }

    [Fact]
    public async Task FillsANarrowedRequest()
    {
        var init = await _sk.InitAsync(Kinds.PersonalData, _owner, null, new[] { "name", "email" });
        // The order of the declared set is the app's own business.
        var code = await Challenge(init.Sid, Kinds.PersonalData, new[] { "email", "name" });
        var values = new Dictionary<string, string> { ["name"] = "Ivan Ivanov", ["email"] = "ivan@example.com" };
        await _sk.HandleEnvelopeAsync(_app.Data(init.Sid, Kinds.PersonalData, code, values, init.Fields));
        Assert.Equal(values, (await _sk.PollAsync(init.Sid, _owner)).Values);
    }

    [Fact]
    public async Task ServesAnAppBuildThatDeclaresNoSetAndSendsTheWholeRecord()
    {
        var init = await _sk.InitAsync(Kinds.CardDetails, _owner, null, new[] { "pan", "exp" });
        // A build from before fields does not read the parameter of the link: no set in meta,
        // the whole former dictionary in the values, the CVV included.
        var reply = await _sk.HandleEnvelopeAsync(_app.OldRequest(init.Sid, Kinds.CardDetails));
        var code = _app.CodeFrom(reply, init.Sid, Kinds.CardDetails);
        var sample = Samples[Kinds.CardDetails];
        var record = new Dictionary<string, string>(sample) { ["cvv"] = "123", ["billingAddress"] = "Lenina 1" };
        await _sk.HandleEnvelopeAsync(_app.Raw("sk-data", new() { ["sid"] = init.Sid, ["kind"] = Kinds.CardDetails, ["code"] = code }, JsonSerializer.Serialize(record)));
        var filled = await _sk.PollAsync(init.Sid, _owner);
        Assert.Equal("filled", filled.State);
        // Exactly the two requested keys: the holder, the address and the CVV are dropped.
        Assert.Equal(new Dictionary<string, string> { ["pan"] = sample["pan"], ["exp"] = sample["exp"] }, filled.Values);
    }

    [Fact]
    public async Task DoesNotCheckTheSetTheAppDeclares()
    {
        var init = await _sk.InitAsync(Kinds.PersonalData, _owner, null, new[] { "name", "email" });
        // The whole dictionary declared and sent for a narrowed request.
        var whole = Kinds.All[Kinds.PersonalData];
        var code = await Challenge(init.Sid, Kinds.PersonalData, whole);
        var sample = Samples[Kinds.PersonalData];
        await _sk.HandleEnvelopeAsync(_app.Data(init.Sid, Kinds.PersonalData, code, sample, whole));
        var filled = await _sk.PollAsync(init.Sid, _owner);
        Assert.Equal(new Dictionary<string, string> { ["name"] = sample["name"], ["email"] = sample["email"] }, filled.Values);
        // A declaration that is not a list of strings is ignored as well.
        var other = await _sk.InitAsync(Kinds.PersonalData, _owner);
        var odd = await _sk.HandleEnvelopeAsync(_app.Raw("sk-data-request", new() { ["sid"] = other.Sid, ["kind"] = Kinds.PersonalData, ["fields"] = "name,email" }));
        Assert.IsType<DataReply.Challenge>(odd);
    }

    [Theory]
    [InlineData(false)]
    [InlineData(true)]
    public async Task NeverHandsTheCardCvvToThePage(bool declared)
    {
        var card = new Dictionary<string, string>(Samples[Kinds.CardDetails]) { ["cvv"] = "123" };
        var init = await _sk.InitAsync(Kinds.CardDetails, _owner);
        var code = await Challenge(init.Sid, Kinds.CardDetails);
        var envelope = declared
            ? _app.Data(init.Sid, Kinds.CardDetails, code, card, Kinds.All[Kinds.CardDetails].Append("cvv"))
            : _app.Data(init.Sid, Kinds.CardDetails, code, card, declare: false);
        await _sk.HandleEnvelopeAsync(envelope);
        Assert.Equal(Samples[Kinds.CardDetails], (await _sk.PollAsync(init.Sid, _owner)).Values);
    }

    [Fact]
    public async Task RejectsDataWithoutAPrecedingRequest()
    {
        var init = await _sk.InitAsync(Kinds.LoginPassword, _owner);
        await FailsWith(() => _sk.HandleEnvelopeAsync(_app.Data(init.Sid, Kinds.LoginPassword, "000000", Samples[Kinds.LoginPassword])), 409, RefusalCode.InProgress);
    }

    [Fact]
    public async Task RejectsDataFromADifferentSenderThanTheRequest()
    {
        var init = await _sk.InitAsync(Kinds.LoginPassword, _owner);
        var code = await Challenge(init.Sid, Kinds.LoginPassword);
        var other = new FakeDataApp(_server.Address);
        await FailsWith(() => _sk.HandleEnvelopeAsync(other.Data(init.Sid, Kinds.LoginPassword, code, Samples[Kinds.LoginPassword])), 409, RefusalCode.InProgress);
    }

    [Fact]
    public async Task LimitsWrongCodesAndThenKillsTheRequest()
    {
        var init = await _sk.InitAsync(Kinds.LoginPassword, _owner);
        await Challenge(init.Sid, Kinds.LoginPassword);
        Task Wrong() => _sk.HandleEnvelopeAsync(_app.Data(init.Sid, Kinds.LoginPassword, "000000", Samples[Kinds.LoginPassword]));
        for (var i = 1; i < SkLogin.MaxCodeAttempts; i++) await FailsWith(Wrong, 400, RefusalCode.CodeInvalid);
        await FailsWith(Wrong, 410, RefusalCode.CodeInvalid);
        await FailsWith(Wrong, 404, RefusalCode.SidExpired);
    }

    [Fact]
    public async Task RejectsASecondRequestForTheSameSid()
    {
        var init = await _sk.InitAsync(Kinds.LoginPassword, _owner);
        await Challenge(init.Sid, Kinds.LoginPassword);
        await FailsWith(() => _sk.HandleEnvelopeAsync(_app.Request(init.Sid, Kinds.LoginPassword)), 409, RefusalCode.InProgress);
    }

    [Fact]
    public async Task RejectsAKindOtherThanTheOneIssuedWithALocalizedMessage()
    {
        var init = await _sk.InitAsync(Kinds.CardDetails, _owner);
        var e = await FailsWith(() => _sk.HandleEnvelopeAsync(_app.Request(init.Sid, Kinds.LoginPassword), Lang.Ru), 400, RefusalCode.KindMismatch);
        Assert.Equal(Messages.Ru.KindMismatch, e.Message);
        // The request is untouched: the right kind goes through.
        Assert.Equal("new", (await _sk.PollAsync(init.Sid, _owner)).State);
        var code = await Challenge(init.Sid, Kinds.CardDetails);
        await FailsWith(() => _sk.HandleEnvelopeAsync(_app.Data(init.Sid, Kinds.LoginPassword, code, Samples[Kinds.LoginPassword])), 400, RefusalCode.KindMismatch);
    }

    [Fact]
    public async Task RejectsNonStringValuesOfTheRequestedKeysAndNonJson()
    {
        var init = await _sk.InitAsync(Kinds.CardDetails, _owner);
        var code = await Challenge(init.Sid, Kinds.CardDetails);
        Func<Task> Bad(object values) => () => _sk.HandleEnvelopeAsync(_app.Data(init.Sid, Kinds.CardDetails, code, values));
        var e = await FailsWith(Bad(new Dictionary<string, object> { ["pan"] = 4111 }), 400, RefusalCode.KindMismatch);
        // The content never reaches the error text.
        Assert.DoesNotContain("4111", e.Message);
        await FailsWith(Bad("not json"), 400, RefusalCode.KindMismatch);
        await FailsWith(Bad(new[] { "a" }), 400, RefusalCode.KindMismatch);
        // Malformed data does not burn the code: the request waits, the right envelope goes through.
        Assert.Equal("challenged", (await _sk.PollAsync(init.Sid, _owner)).State);
        await _sk.HandleEnvelopeAsync(_app.Data(init.Sid, Kinds.CardDetails, code, Samples[Kinds.CardDetails]));
        Assert.Equal("filled", (await _sk.PollAsync(init.Sid, _owner)).State);
    }

    [Fact]
    public async Task AnswersChallengeV2WithTheBrowserContextWhenTheAppAsksForIt()
    {
        var sk = Service(site: null, target: Target, describe: (ctx, _) => new[] { new ContextItem("Browser", ctx.Ua) });
        var init = await sk.InitAsync(Kinds.LoginPassword, _owner, new RequestContext("8.8.8.8", "Firefox"));
        var (text, data) = _app.Open(await sk.HandleEnvelopeAsync(_app.Request(init.Sid, Kinds.LoginPassword, challenge: Context.ChallengeV2)));
        Assert.Equal(
            JsonSerializer.Serialize(new Dictionary<string, object> { ["target"] = Target, ["v"] = 1, ["sid"] = init.Sid, ["kind"] = "login-password", ["challenge"] = 2 }),
            data.GetRawText());
        var challenge = JsonDocument.Parse(text).RootElement;
        var item = Assert.Single(challenge.GetProperty("items").EnumerateArray());
        Assert.Equal("Browser", item.GetProperty("name").GetString());
        Assert.Equal("Firefox", item.GetProperty("value").GetString());
        await sk.HandleEnvelopeAsync(_app.Data(init.Sid, Kinds.LoginPassword, challenge.GetProperty("code").GetString()!, Samples[Kinds.LoginPassword]));
        Assert.Equal("filled", (await sk.PollAsync(init.Sid, _owner)).State);
    }

    [Fact]
    public async Task RestartsTheTtlWhenTheAppScans()
    {
        var init = await _sk.InitAsync(Kinds.LoginPassword, _owner);
        _now += TtlMs - 1;
        var code = await Challenge(init.Sid, Kinds.LoginPassword);
        _now += TtlMs - 1;
        var poll = await _sk.PollAsync(init.Sid, _owner);
        Assert.Equal("challenged", poll.State);
        Assert.Equal(1, poll.ExpiresInMs);
        await _sk.HandleEnvelopeAsync(_app.Data(init.Sid, Kinds.LoginPassword, code, Samples[Kinds.LoginPassword]));
        Assert.Equal("filled", (await _sk.PollAsync(init.Sid, _owner)).State);
    }

    [Fact]
    public async Task ExpiresTheSidAfterItsTtl()
    {
        var init = await _sk.InitAsync(Kinds.LoginPassword, _owner);
        _now += TtlMs + 1;
        await FailsWith(() => _sk.HandleEnvelopeAsync(_app.Request(init.Sid, Kinds.LoginPassword)), 404, RefusalCode.SidExpired);
        Assert.Equal("expired", (await _sk.PollAsync(init.Sid, _owner)).State);
    }

    [Fact]
    public async Task CancelsAChallengedRequestOnCancelFromTheSameSender()
    {
        var init = await _sk.InitAsync(Kinds.LoginPassword, _owner);
        var code = await Challenge(init.Sid, Kinds.LoginPassword);
        Assert.IsType<DataReply.Cancelled>(await _sk.HandleEnvelopeAsync(_app.Cancel(init.Sid)));
        Assert.Equal(new DataRequestPoll("cancelled"), await _sk.PollAsync(init.Sid, _owner));
        await FailsWith(() => _sk.HandleEnvelopeAsync(_app.Data(init.Sid, Kinds.LoginPassword, code, Samples[Kinds.LoginPassword])), 409, RefusalCode.InProgress);
        await FailsWith(() => _sk.HandleEnvelopeAsync(_app.Cancel(init.Sid)), 409, RefusalCode.InProgress);
        Assert.Equal(new DataRequestPoll("cancelled"), await _sk.PollAsync(init.Sid, _owner));
    }

    [Fact]
    public async Task IgnoresACancelFromAnotherSenderOrBeforeTheRequest()
    {
        var init = await _sk.InitAsync(Kinds.LoginPassword, _owner);
        await FailsWith(() => _sk.HandleEnvelopeAsync(_app.Cancel(init.Sid)), 409, RefusalCode.InProgress);
        var code = await Challenge(init.Sid, Kinds.LoginPassword);
        var other = new FakeDataApp(_server.Address);
        await FailsWith(() => _sk.HandleEnvelopeAsync(other.Cancel(init.Sid)), 409, RefusalCode.InProgress);
        var poll = await _sk.PollAsync(init.Sid, _owner);
        Assert.Equal("challenged", poll.State);
        Assert.NotNull(poll.ExpiresInMs);
        var reply = Assert.IsType<DataReply.Filled>(await _sk.HandleEnvelopeAsync(_app.Data(init.Sid, Kinds.LoginPassword, code, Samples[Kinds.LoginPassword])));
        Assert.Equal(_app.Keys.Address, reply.Address);
    }

    [Fact]
    public async Task RejectsGarbageForeignEnvelopesAnotherTargetAndMetaWithoutKind()
    {
        var init = await _sk.InitAsync(Kinds.LoginPassword, _owner);
        await FailsWith(() => _sk.HandleEnvelopeAsync("hello"), 400, RefusalCode.BadEnvelope);

        var otherServer = Identity.DeriveIdentityKeys(Identity.GenerateMnemonic());
        var notForUs = new FakeDataApp(otherServer.Address).Request(init.Sid, Kinds.LoginPassword);
        await FailsWith(() => _sk.HandleEnvelopeAsync(notForUs), 400, RefusalCode.BadEnvelope);

        var otherTarget = new FakeDataApp(_server.Address, "someone-else").Request(init.Sid, Kinds.LoginPassword);
        await FailsWith(() => _sk.HandleEnvelopeAsync(otherTarget), 400, RefusalCode.BadMeta);

        var noKind = _app.Raw("sk-data-request", new() { ["sid"] = init.Sid });
        await FailsWith(() => _sk.HandleEnvelopeAsync(noKind), 400, RefusalCode.BadMeta);

        var loginEnvelope = _app.Raw("sk-login", new() { ["sid"] = init.Sid, ["kind"] = Kinds.LoginPassword });
        await FailsWith(() => _sk.HandleEnvelopeAsync(loginEnvelope), 400, RefusalCode.BadMeta);
        Assert.Equal("new", (await _sk.PollAsync(init.Sid, _owner)).State);
    }

    [Fact]
    public async Task HidesTheRequestFromASessionOtherThanItsOwner()
    {
        var init = await _sk.InitAsync(Kinds.CardDetails, _owner);
        var code = await Challenge(init.Sid, Kinds.CardDetails);
        await _sk.HandleEnvelopeAsync(_app.Data(init.Sid, Kinds.CardDetails, code, Samples[Kinds.CardDetails]));
        Assert.Equal("expired", (await _sk.PollAsync(init.Sid, _stranger)).State);
        // The owner still gets the values: a stranger's poll did not burn them.
        Assert.Equal("filled", (await _sk.PollAsync(init.Sid, _owner)).State);
    }

    [Fact]
    public void KeepsTheKindDictionariesAsAgreedWithTheApp()
    {
        Assert.Equal(new[] { "login-password", "card-details", "personal-data" }, Kinds.Ids);
        Assert.Equal(new[] { "site", "login", "password" }, Kinds.All[Kinds.LoginPassword]);
        // The card's CVV is a field of the vault record, not of the request dictionary.
        Assert.Equal(new[] { "holder", "pan", "exp", "billingAddress" }, Kinds.All[Kinds.CardDetails]);
        Assert.Equal(new[] { "name", "birthdate", "phone", "email", "address" }, Kinds.All[Kinds.PersonalData]);
        Assert.True(Kinds.IsKind("card-details"));
        Assert.False(Kinds.IsKind("cvv"));
        Assert.False(Kinds.IsKind(null));
    }

    [Fact]
    public void OwnerKeyIsTheSameAsInTheNodeCore()
    {
        // sha256("session-token-a") in base64url, as createHash('sha256').update(token).digest('base64url').
        Assert.Equal(
            Convert.ToBase64String(System.Security.Cryptography.SHA256.HashData("session-token-a"u8.ToArray())).TrimEnd('=').Replace('+', '-').Replace('/', '_'),
            _owner);
        Assert.NotEqual(_owner, _stranger);
        Assert.DoesNotContain("session-token", _owner);
    }

    [Fact]
    public async Task PutsTheLinesOfTheServiceAboutTheRequestBeforeTheBrowserContext()
    {
        // The store round-trips through JSON: the lines survive an external store.
        var sk = Service(site: null, target: Target, describe: (ctx, _) => new[] { new ContextItem("Browser", ctx.Ua) }, store: new JsonDataStore());
        var lines = new[] { new ContextItem("Shop", "Test store"), new ContextItem("Amount", "100.00 ₽") };
        async Task<(string Name, string Value)[]> ItemsOf(string sid)
        {
            var (text, _) = _app.Open(await sk.HandleEnvelopeAsync(_app.Request(sid, Kinds.CardDetails, challenge: Context.ChallengeV2)));
            return JsonDocument.Parse(text).RootElement.GetProperty("items").EnumerateArray()
                .Select(i => (i.GetProperty("name").GetString()!, i.GetProperty("value").GetString()!)).ToArray();
        }

        var withBrowser = await sk.InitAsync(Kinds.CardDetails, _owner, new RequestContext("8.8.8.8", "Firefox"), items: lines);
        Assert.Equal(new[] { ("Shop", "Test store"), ("Amount", "100.00 ₽"), ("Browser", "Firefox") }, await ItemsOf(withBrowser.Sid));
        // The lines are not a part of the link: the app reads them only from the encrypted challenge.
        Assert.DoesNotContain("Test", withBrowser.PayloadUrl);
        // No browser context: the lines alone.
        var alone = await sk.InitAsync(Kinds.CardDetails, _owner, items: lines);
        Assert.Equal(new[] { ("Shop", "Test store"), ("Amount", "100.00 ₽") }, await ItemsOf(alone.Sid));
        // A build that asks for challenge v1 gets the bare code, as before.
        var old = await sk.InitAsync(Kinds.CardDetails, _owner, items: lines);
        _app.CodeFrom(await sk.HandleEnvelopeAsync(_app.Request(old.Sid, Kinds.CardDetails)), old.Sid, Kinds.CardDetails);
    }

    [Fact]
    public async Task WorksThroughAJsonRoundTrippingStoreAndWipesTheValues()
    {
        var store = new JsonDataStore();
        var sk = Service(store: store);
        var init = await sk.InitAsync(Kinds.CardDetails, _owner, new RequestContext("1.2.3.4", "UA", "macOS"), new[] { "pan", "exp" });
        var code = _app.CodeFrom(await sk.HandleEnvelopeAsync(_app.Request(init.Sid, Kinds.CardDetails)), init.Sid, Kinds.CardDetails);
        await sk.HandleEnvelopeAsync(_app.Data(init.Sid, Kinds.CardDetails, code, Samples[Kinds.CardDetails]));
        var filled = await sk.PollAsync(init.Sid, _owner);
        Assert.Equal(new Dictionary<string, string> { ["pan"] = "4111 1111 1111 1111", ["exp"] = "12/29" }, filled.Values);
        // Handed over: nothing of the request is left in the store.
        Assert.Equal(0, store.Count);
    }

    [Fact]
    public async Task ReportsEveryNewStateWithTheOwnerAndWithoutTheValuesAndAFailingHookFailsNothing()
    {
        var seen = new List<DataStateEvent>();
        var sk = new SkDataRequest(new SkDataRequestOptions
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
        var init = await sk.InitAsync(Kinds.CardDetails, _owner);
        var code = _app.CodeFrom(await sk.HandleEnvelopeAsync(_app.Request(init.Sid, Kinds.CardDetails)), init.Sid, Kinds.CardDetails);
        // A wrong code changes the entry, not the state: nothing to report.
        await FailsWith(() => sk.HandleEnvelopeAsync(_app.Data(init.Sid, Kinds.CardDetails, "000000", Samples[Kinds.CardDetails])), 400);
        await sk.HandleEnvelopeAsync(_app.Data(init.Sid, Kinds.CardDetails, code, Samples[Kinds.CardDetails]));
        var cancelled = await sk.InitAsync(Kinds.CardDetails, _stranger);
        await sk.HandleEnvelopeAsync(_app.Request(cancelled.Sid, Kinds.CardDetails));
        await sk.HandleEnvelopeAsync(_app.Cancel(cancelled.Sid));

        Assert.Equal(
            new[]
            {
                new DataStateEvent(init.Sid, "challenged", _owner), new DataStateEvent(init.Sid, "filled", _owner),
                new DataStateEvent(cancelled.Sid, "challenged", _stranger), new DataStateEvent(cancelled.Sid, "cancelled", _stranger),
            },
            seen);
        // The event is a signal: the page still comes for the values with its session.
        Assert.DoesNotContain("4111", JsonSerializer.Serialize(seen));
        Assert.Equal("filled", (await sk.PollAsync(init.Sid, _owner)).State);
    }

    // Several replicas over one store: requests for the same sid run together and each reads its own copy.

    private async Task<(SkDataRequest Sk, string Sid, string Code)> ChallengedOnASharedStore()
    {
        var sk = Service(store: new JsonDataStore());
        var init = await sk.InitAsync(Kinds.CardDetails, _owner);
        var code = _app.CodeFrom(await sk.HandleEnvelopeAsync(_app.Request(init.Sid, Kinds.CardDetails)), init.Sid, Kinds.CardDetails);
        return (sk, init.Sid, code);
    }

    [Fact]
    public async Task CountsEveryWrongCodeHoweverManyArriveTogether()
    {
        var (sk, sid, code) = await ChallengedOnASharedStore();
        var (_, refused) = await Together.Run(12, _ => sk.HandleEnvelopeAsync(_app.Data(sid, Kinds.CardDetails, "000000", Samples[Kinds.CardDetails])));
        var expected = Enumerable.Repeat(400, SkLogin.MaxCodeAttempts - 1).Concat(Enumerable.Repeat(404, 12 - SkLogin.MaxCodeAttempts)).Append(410).ToList();
        expected.Sort();
        Assert.Equal(expected, refused);
        await FailsWith(() => sk.HandleEnvelopeAsync(_app.Data(sid, Kinds.CardDetails, code, Samples[Kinds.CardDetails])), 404, RefusalCode.SidExpired);
    }

    [Fact]
    public async Task TwoPhonesScanOneQrOneGetsTheChallenge()
    {
        var sk = Service(store: new JsonDataStore());
        var phones = new[] { _app, new FakeDataApp(_server.Address) };
        var init = await sk.InitAsync(Kinds.CardDetails, _owner);
        var (done, refused) = await Together.Run(2, i => sk.HandleEnvelopeAsync(phones[i].Request(init.Sid, Kinds.CardDetails)));
        Assert.IsType<DataReply.Challenge>(Assert.Single(done));
        Assert.Equal(new[] { 409 }, refused);
    }

    [Fact]
    public async Task HandsTheValuesToOneOfSeveralPollsOfTheOwner()
    {
        var (sk, sid, code) = await ChallengedOnASharedStore();
        await sk.HandleEnvelopeAsync(_app.Data(sid, Kinds.CardDetails, code, Samples[Kinds.CardDetails]));
        var (polls, _) = await Together.Run(5, _ => sk.PollAsync(sid, _owner));
        Assert.Equal("4111 1111 1111 1111", Assert.Single(polls, poll => poll.State == "filled").Values!["pan"]);
        Assert.Equal(4, polls.Count(poll => poll.State == "expired" && poll.Values is null));
    }

    [Fact]
    public async Task TheAppSendsItsDataTwiceTheSecondFindsTheRequestTaken()
    {
        var (sk, sid, code) = await ChallengedOnASharedStore();
        var (done, refused) = await Together.Run(2, _ => sk.HandleEnvelopeAsync(_app.Data(sid, Kinds.CardDetails, code, Samples[Kinds.CardDetails])));
        Assert.IsType<DataReply.Filled>(Assert.Single(done));
        Assert.Equal(new[] { 409 }, refused);
    }
}

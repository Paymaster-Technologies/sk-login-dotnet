using System.Text.Json;
using Paymastech.SkLogin.Crypto;

namespace Paymastech.SkLogin.Tests;

/// <summary>Fake app: exactly what sendSkLogin in lib/services/sk_login.dart does.</summary>
internal sealed class FakeApp
{
    public IdentityKeys Keys { get; } = Identity.DeriveIdentityKeys(Identity.GenerateMnemonic());
    private readonly string _server;
    private readonly string _target;

    public FakeApp(string server, string target = LoginTests.Target)
    {
        _server = server;
        _target = target;
    }

    public string Request(string sid, int? challenge = null) =>
        Envelope.Encrypt(Keys, _server, string.Empty, SkLogin.LoginMeta(_target, "sk-login", sid, challenge ?? Context.ChallengeV1));

    public string Code(string sid, string code) => Envelope.Encrypt(Keys, _server, code, SkLogin.LoginMeta(_target, "sk-login-code", sid));
    public string Cancel(string sid) => Envelope.Encrypt(Keys, _server, string.Empty, SkLogin.LoginMeta(_target, "sk-login-cancel", sid));

    public (string Text, JsonElement Meta) Open(EnvelopeReply reply)
    {
        var armored = Assert.IsType<EnvelopeReply.Challenge>(reply).Armored;
        var content = Envelope.Decrypt(Keys.X25519Private, armored);
        return (content.Text, JsonDocument.Parse(content.Meta!).RootElement);
    }

    public string CodeFrom(EnvelopeReply reply, string sid)
    {
        var (text, meta) = Open(reply);
        Assert.Equal("sk-login-challenge", meta.GetProperty("type").GetString());
        Assert.Equal(sid, meta.GetProperty("data").GetProperty("sid").GetString());
        Assert.False(meta.GetProperty("data").TryGetProperty("challenge", out _));
        Assert.Matches(@"^\d{6}$", text);
        return text;
    }
}

public class LoginTests
{
    /// <summary>The service is a site: its host is the target id in every envelope.</summary>
    public const string Target = "demo.example";

    private long _now = 1_700_000_000_000;
    private readonly IdentityKeys _server = Identity.DeriveIdentityKeys(Identity.GenerateMnemonic());

    private SkLogin<string> Login(Action<SkLoginOptionsBuilder>? configure = null, IReadOnlyCollection<string>? legacyTargets = null)
    {
        var b = new SkLoginOptionsBuilder();
        configure?.Invoke(b);
        return new SkLogin<string>(new SkLoginOptions<string>
        {
            Identity = _server,
            Site = Target,
            LegacyTargets = legacyTargets,
            Access = b.AccessByRequest is null ? b.Access ?? (address => ValueTask.FromResult(AccessDecision<string>.Granted("user:" + address))) : null,
            AccessByRequest = b.AccessByRequest,
            Ttl = b.Ttl ?? SkLogin.DefaultSidTtl,
            Messages = b.Messages,
            Geo = b.Geo,
            Store = b.Store,
            OnState = b.OnState,
            Now = () => _now,
        });
    }

    private sealed class SkLoginOptionsBuilder
    {
        public AccessDecider<string>? Access;
        public RequestAccessDecider<string>? AccessByRequest;
        public TimeSpan? Ttl = null;
        public IReadOnlyDictionary<Lang, Messages>? Messages;
        public GeoLookup? Geo;
        public IPendingStore<string>? Store;
        public Func<LoginStateEvent, Task>? OnState;
    }

    private SkLogin<string> With(string? site, string? target, IReadOnlyCollection<string>? legacy = null) =>
        new(new SkLoginOptions<string> { Identity = _server, Site = site, Target = target, LegacyTargets = legacy, Access = a => ValueTask.FromResult(AccessDecision<string>.Granted(a)) });

    [Fact]
    public async Task IssuesPayloadTheAppCanParse()
    {
        var login = Login();
        var init = await login.InitAsync();
        var uri = new Uri(init.PayloadUrl);
        Assert.Equal("https://secretkeeper.net/auth", uri.GetLeftPart(UriPartial.Path));
        var query = System.Web.HttpUtility.ParseQueryString(uri.Query);
        Assert.Equal("1", query["v"]);
        Assert.Equal(init.Sid, query["sid"]);
        // The site and the server address: the app derives https://demo.example/sk/login and encrypts to the address.
        Assert.Equal(Target, query["site"]);
        Assert.Equal(login.ServerAddress, query["address"]);
        Assert.Null(query["target"]);
        Assert.StartsWith("sk://auth?", init.SchemeUrl);
        Assert.Equal(init.PayloadUrl.Split('?')[1], init.SchemeUrl.Split('?')[1]);
        Assert.Equal(_now + 120_000, init.ExpiresAt);
        Assert.Equal(120_000, init.TtlMs);
        Assert.Equal(120_000, init.ExpiresInMs);
        Assert.Equal("new", (await login.PollAsync(init.Sid)).State);
    }

    [Fact]
    public void SiteIsNormalisedAndValidatedLikeTheAppDoes()
    {
        var login = With("  Demo.Example ", null);
        Assert.Equal("demo.example", login.Site);
        Assert.Equal("demo.example", login.Target);
        Assert.Equal("xn--bcher-kva.example", With("xn--bcher-kva.example", null).Target);
        Assert.Equal("a.b-c.example", With("a.b-c.example", null).Target);

        foreach (var bad in new[] { "demo", "https://demo.example", "demo.example:443", "localhost", "127.0.0.1", "-demo.example", "demo.example.", "b\u00fccher.example", "" })
            Assert.Contains(bad == "" ? "exactly one of" : "bare ASCII host", Assert.Throws<ArgumentException>(() => With(bad, null)).Message);
        Assert.Contains("exactly one of", Assert.Throws<ArgumentException>(() => With(null, null)).Message);
        Assert.Contains("exactly one of", Assert.Throws<ArgumentException>(() => With("demo.example", "demo")).Message);
    }

    [Fact]
    public async Task SiteMayCarryAPathForAnApplicationBelowTheRootOfTheHost()
    {
        // The host is lower-cased, the case of the path is kept: it is a part of the URL the app posts to.
        var login = With(" Example.COM/My_Application ", null);
        Assert.Equal("example.com/My_Application", login.Site);
        Assert.Equal("example.com/My_Application", login.Target);
        foreach (var good in new[] { "example.com/a", "example.com/a/b-c/d.e~f_1", "example.com/sk", "example.com/...", "example.com/" + new string('a', 63) })
            Assert.Equal(good, SkLogin.NormalizeSite(good));
        foreach (var bad in new[]
                 {
                     "example.com/", "example.com//a", "example.com/a/", "example.com/.", "example.com/..", "example.com/a/../b", "example.com/a/./b",
                     "example.com/a%20b", "example.com/a?b=1", "example.com/a#b", "example.com/a b", "example.com/\u043f\u0443\u0442\u044c", "example.com/a\\b",
                     "example.com:8443/a", "/a", "example.com/" + new string('a', 64),
                 })
        {
            Assert.Null(SkLogin.NormalizeSite(bad));
            Assert.Contains("bare ASCII host", Assert.Throws<ArgumentException>(() => With(bad, null)).Message);
        }

        // The QR carries the site as it is, the slash included; the same value goes to meta.data.target.
        var init = await login.InitAsync();
        Assert.Contains($"&site=example.com/My_Application&address={login.ServerAddress}", init.PayloadUrl);
        Assert.Equal("example.com/My_Application", System.Web.HttpUtility.ParseQueryString(new Uri(init.PayloadUrl).Query)["site"]);
        var app = new FakeApp(login.ServerAddress, "example.com/My_Application");
        var (_, meta) = app.Open(await login.HandleEnvelopeAsync(app.Request(init.Sid)));
        Assert.Equal("example.com/My_Application", meta.GetProperty("data").GetProperty("target").GetString());

        // The site is compared as a whole: the bare host, another path or another case of the path is another service.
        foreach (var other in new[] { "example.com", "example.com/other", "example.com/my_application" })
        {
            var next = await login.InitAsync();
            var e = await Assert.ThrowsAsync<LoginException>(() => login.HandleEnvelopeAsync(new FakeApp(login.ServerAddress, other).Request(next.Sid)));
            Assert.Equal(RefusalCode.BadMeta, e.Code);
        }
    }

    [Fact]
    public async Task EmbeddedTargetPutsTheIdIntoThePayload()
    {
        var login = With(null, "tetatet");
        Assert.Null(login.Site);
        Assert.Equal("tetatet", login.Target);
        var init = await login.InitAsync();
        var query = System.Web.HttpUtility.ParseQueryString(new Uri(init.PayloadUrl).Query);
        Assert.Equal("tetatet", query["target"]);
        Assert.Null(query["site"]);
        Assert.Null(query["address"]);
        var app = new FakeApp(login.ServerAddress, "tetatet");
        Assert.IsType<EnvelopeReply.Challenge>(await login.HandleEnvelopeAsync(app.Request(init.Sid)));
    }

    [Fact]
    public async Task LegacyTargetsAreAcceptedInEnvelopesButNotAdvertised()
    {
        var login = Login(legacyTargets: new[] { "demo" });
        Assert.True(login.Accepts("demo"));
        Assert.True(login.Accepts(Target));
        Assert.False(login.Accepts("another"));
        Assert.False(login.Accepts(null));
        var init = await login.InitAsync();
        Assert.Contains($"site={Target}", init.PayloadUrl);
        Assert.DoesNotContain("target=", init.PayloadUrl);
        // An older app build that knows the service by its embedded id completes the sign-in; the challenge meta keeps the current id.
        var oldApp = new FakeApp(login.ServerAddress, "demo");
        var (_, meta) = oldApp.Open(await login.HandleEnvelopeAsync(oldApp.Request(init.Sid)));
        Assert.Equal(Target, meta.GetProperty("data").GetProperty("target").GetString());
        Assert.Equal("challenged", (await login.PollAsync(init.Sid)).State);
    }

    [Fact]
    public async Task TwoStepRequestChallengeCodeAuthenticatedOnce()
    {
        var login = Login();
        var app = new FakeApp(login.ServerAddress);
        var init = await login.InitAsync();

        var reply = await login.HandleEnvelopeAsync(app.Request(init.Sid), Lang.Ru);
        var code = app.CodeFrom(reply, init.Sid);
        Assert.Equal("challenged", (await login.PollAsync(init.Sid)).State);

        var accepted = Assert.IsType<EnvelopeReply.CodeAccepted>(await login.HandleEnvelopeAsync(app.Code(init.Sid, code)));
        Assert.Equal(app.Keys.Address, accepted.Address);

        var poll = await login.PollAsync(init.Sid);
        Assert.Equal("authenticated", poll.State);
        Assert.Equal("user:" + app.Keys.Address, poll.User);
        // The session is not issued a second time.
        Assert.Equal("expired", (await login.PollAsync(init.Sid)).State);
    }

    [Fact]
    public async Task TellsTheAccessDeciderWhichRequestTheAddressProved()
    {
        var requests = new List<(string Address, AccessRequest Request)>();
        var login = Login(b => b.AccessByRequest = (address, request) =>
        {
            requests.Add((address, request));
            return ValueTask.FromResult(AccessDecision<string>.Granted("user:" + address));
        });
        var app = new FakeApp(login.ServerAddress);
        var ctx = new RequestContext("203.0.113.9", "xunit");
        var init = await login.InitAsync(ctx);
        var code = app.CodeFrom(await login.HandleEnvelopeAsync(app.Request(init.Sid)), init.Sid);
        await login.HandleEnvelopeAsync(app.Code(init.Sid, code));
        Assert.Equal(new[] { (app.Keys.Address, new AccessRequest(init.Sid, ctx)) }, requests);

        // The code typed into the browser asks the same way; a request opened without a context has none.
        var typed = await login.InitAsync();
        var typedCode = app.CodeFrom(await login.HandleEnvelopeAsync(app.Request(typed.Sid)), typed.Sid);
        await login.SubmitCodeAsync(typed.Sid, typedCode);
        Assert.Equal((app.Keys.Address, new AccessRequest(typed.Sid, null)), requests[1]);

        // A second factor: the decider refuses an address that is not the one the request was made for.
        var strict = Login(b => b.AccessByRequest = (address, request) => ValueTask.FromResult(request.Sid == init.Sid
            ? AccessDecision<string>.Granted("user:" + address)
            : AccessDecision<string>.Denied("wrong-account")));
        var other = await strict.InitAsync();
        var otherCode = app.CodeFrom(await strict.HandleEnvelopeAsync(app.Request(other.Sid)), other.Sid);
        var e = await Assert.ThrowsAsync<LoginException>(() => strict.HandleEnvelopeAsync(app.Code(other.Sid, otherCode)));
        Assert.Equal(403, e.Status);
        Assert.Equal(RefusalCode.AccessDenied, e.Code);
        Assert.Equal("wrong-account", e.Reason);
        var poll = await strict.PollAsync(other.Sid);
        Assert.Equal(("denied", "wrong-account"), (poll.State, poll.Reason));
    }

    [Fact]
    public void TakesExactlyOneOfTheTwoAccessSettings()
    {
        AccessDecider<string> byAddress = a => ValueTask.FromResult(AccessDecision<string>.Granted(a));
        RequestAccessDecider<string> byRequest = (a, _) => ValueTask.FromResult(AccessDecision<string>.Granted(a));
        var none = Assert.Throws<ArgumentException>(() => new SkLogin<string>(new SkLoginOptions<string> { Identity = _server, Site = Target }));
        Assert.Contains("exactly one of Access", none.Message);
        var both = Assert.Throws<ArgumentException>(() => new SkLogin<string>(new SkLoginOptions<string> { Identity = _server, Site = Target, Access = byAddress, AccessByRequest = byRequest }));
        Assert.Contains("exactly one of Access", both.Message);
    }

    [Fact]
    public async Task PollReportsTheTimeLeftByTheServerClockWhileTheRequestIsOpen()
    {
        var login = Login();
        var app = new FakeApp(login.ServerAddress);
        var init = await login.InitAsync();
        _now += 30_000;
        Assert.Equal(new PollResult<string>("new", ExpiresInMs: 90_000), await login.PollAsync(init.Sid));
        var code = app.CodeFrom(await login.HandleEnvelopeAsync(app.Request(init.Sid)), init.Sid);
        _now += 10_000;
        // The TTL restarted on the scan: the browser learns it from ExpiresInMs, not from its own clock.
        Assert.Equal(new PollResult<string>("challenged", ExpiresInMs: 110_000), await login.PollAsync(init.Sid));
        // A settled request has no countdown.
        await login.HandleEnvelopeAsync(app.Code(init.Sid, code));
        Assert.Null((await login.PollAsync(init.Sid)).ExpiresInMs);
    }

    [Fact]
    public async Task RefusesUnknownAddressWithLocalizedMessage()
    {
        var login = Login(b => b.Access = _ => ValueTask.FromResult(AccessDecision<string>.Denied("unknown")));
        var app = new FakeApp(login.ServerAddress);
        var init = await login.InitAsync();
        var code = app.CodeFrom(await login.HandleEnvelopeAsync(app.Request(init.Sid)), init.Sid);

        var e = await Assert.ThrowsAsync<LoginException>(() => login.HandleEnvelopeAsync(app.Code(init.Sid, code), Lang.Ru));
        Assert.Equal(403, e.Status);
        Assert.Equal(RefusalCode.AccessDenied, e.Code);
        Assert.Equal("unknown", e.Reason);
        Assert.Equal(Messages.Ru.AccessDenied, e.Message);

        var poll = await login.PollAsync(init.Sid);
        Assert.Equal("denied", poll.State);
        Assert.Equal("unknown", poll.Reason);
    }

    [Fact]
    public async Task UsesDecisionMessageAndServiceOverrides()
    {
        var login = Login(b =>
        {
            b.Access = _ => ValueTask.FromResult(AccessDecision<string>.Denied("blocked", new Dictionary<Lang, string> { [Lang.En] = "Nope" }));
        });
        var app = new FakeApp(login.ServerAddress);
        var init = await login.InitAsync();
        var code = app.CodeFrom(await login.HandleEnvelopeAsync(app.Request(init.Sid)), init.Sid);
        var e = await Assert.ThrowsAsync<LoginException>(() => login.HandleEnvelopeAsync(app.Code(init.Sid, code), Lang.Ru));
        Assert.Equal("Nope", e.Message); // no ru, fall back to en

        var login2 = Login(b =>
        {
            b.Access = _ => ValueTask.FromResult(AccessDecision<string>.Denied("x"));
            b.Messages = new Dictionary<Lang, Messages> { [Lang.Ru] = Messages.Ru with { AccessDenied = "Members only" } };
        });
        var app2 = new FakeApp(login2.ServerAddress);
        var init2 = await login2.InitAsync();
        var code2 = app2.CodeFrom(await login2.HandleEnvelopeAsync(app2.Request(init2.Sid)), init2.Sid);
        var e2 = await Assert.ThrowsAsync<LoginException>(() => login2.HandleEnvelopeAsync(app2.Code(init2.Sid, code2), Lang.Ru));
        Assert.Equal("Members only", e2.Message);
    }

    [Fact]
    public async Task AcceptsCodeTypedIntoTheBrowser()
    {
        var login = Login();
        var app = new FakeApp(login.ServerAddress);
        var init = await login.InitAsync();
        var code = app.CodeFrom(await login.HandleEnvelopeAsync(app.Request(init.Sid)), init.Sid);

        var wrong = await Assert.ThrowsAsync<LoginException>(() => login.SubmitCodeAsync(init.Sid, "000000"));
        Assert.Equal(400, wrong.Status);
        Assert.Equal(RefusalCode.CodeInvalid, wrong.Code);

        Assert.Equal("user:" + app.Keys.Address, await login.SubmitCodeAsync(init.Sid, " " + code + " "));
        Assert.Equal("expired", (await login.PollAsync(init.Sid)).State);
        var again = await Assert.ThrowsAsync<LoginException>(() => login.SubmitCodeAsync(init.Sid, code));
        Assert.Equal(RefusalCode.SidExpired, again.Code);
    }

    [Fact]
    public async Task LimitsWrongCodeAttempts()
    {
        var login = Login();
        var app = new FakeApp(login.ServerAddress);
        var init = await login.InitAsync();
        app.CodeFrom(await login.HandleEnvelopeAsync(app.Request(init.Sid)), init.Sid);
        for (var i = 1; i < SkLogin.MaxCodeAttempts; i++)
            Assert.Equal(400, (await Assert.ThrowsAsync<LoginException>(() => login.SubmitCodeAsync(init.Sid, "000000"))).Status);
        var last = await Assert.ThrowsAsync<LoginException>(() => login.SubmitCodeAsync(init.Sid, "000000"));
        Assert.Equal(410, last.Status);
        Assert.Equal("expired", (await login.PollAsync(init.Sid)).State);
    }

    [Fact]
    public async Task RejectsOtherSenderAndSecondRequest()
    {
        var login = Login();
        var app = new FakeApp(login.ServerAddress);
        var other = new FakeApp(login.ServerAddress);
        var init = await login.InitAsync();
        var code = app.CodeFrom(await login.HandleEnvelopeAsync(app.Request(init.Sid)), init.Sid);

        var second = await Assert.ThrowsAsync<LoginException>(() => login.HandleEnvelopeAsync(other.Request(init.Sid)));
        Assert.Equal(409, second.Status);
        var stolen = await Assert.ThrowsAsync<LoginException>(() => login.HandleEnvelopeAsync(other.Code(init.Sid, code)));
        Assert.Equal(RefusalCode.InProgress, stolen.Code);
        Assert.IsType<EnvelopeReply.CodeAccepted>(await login.HandleEnvelopeAsync(app.Code(init.Sid, code)));
    }

    [Fact]
    public async Task ChallengeV2CarriesBrowserContext()
    {
        var login = Login(b => b.Geo = ip => ip == "77.88.8.8" ? new GeoPlace("Moscow", "RU") : null);
        var app = new FakeApp(login.ServerAddress);
        var ctx = new RequestContext("77.88.8.8", "Mozilla/5.0 (Macintosh; Intel Mac OS X 10_15_7) AppleWebKit/537.36 (KHTML, like Gecko) Chrome/140.0.0.0 Safari/537.36");
        var init = await login.InitAsync(ctx);

        var (text, meta) = app.Open(await login.HandleEnvelopeAsync(app.Request(init.Sid, Context.ChallengeV2), Lang.Ru));
        Assert.Equal(2, meta.GetProperty("data").GetProperty("challenge").GetInt32());
        var json = JsonDocument.Parse(text).RootElement;
        var code = json.GetProperty("code").GetString()!;
        Assert.Matches(@"^\d{6}$", code);
        var items = json.GetProperty("items").EnumerateArray().Select(i => (i.GetProperty("name").GetString()!, i.GetProperty("value").GetString()!)).ToList();
        Assert.Equal(new[] { ("Откуда", "Moscow, Russia"), ("IP-адрес", "77.88.8.8"), ("Браузер", "Chrome, macOS") }, items);

        Assert.IsType<EnvelopeReply.CodeAccepted>(await login.HandleEnvelopeAsync(app.Code(init.Sid, code)));
    }

    [Fact]
    public async Task V1StaysBareCodeAndV2WithoutContextHasEmptyItems()
    {
        var login = Login();
        var app = new FakeApp(login.ServerAddress);
        var init = await login.InitAsync(new RequestContext("1.2.3.4", "Mozilla/5.0 Firefox/130.0"));
        app.CodeFrom(await login.HandleEnvelopeAsync(app.Request(init.Sid)), init.Sid);

        var init2 = await login.InitAsync();
        var (text, _) = app.Open(await login.HandleEnvelopeAsync(app.Request(init2.Sid, 2)));
        Assert.Empty(JsonDocument.Parse(text).RootElement.GetProperty("items").EnumerateArray());
    }

    [Fact]
    public async Task RestartsTtlOnScanAndExpiresOtherwise()
    {
        var login = Login();
        var app = new FakeApp(login.ServerAddress);
        var init = await login.InitAsync();
        _now += 119_000;
        var code = app.CodeFrom(await login.HandleEnvelopeAsync(app.Request(init.Sid)), init.Sid);
        _now += 119_000; // 238 s since the request, but the scan restarted the TTL
        Assert.Equal("challenged", (await login.PollAsync(init.Sid)).State);
        _now += 2_000;
        Assert.Equal("expired", (await login.PollAsync(init.Sid)).State);
        var e = await Assert.ThrowsAsync<LoginException>(() => login.HandleEnvelopeAsync(app.Code(init.Sid, code)));
        Assert.Equal(404, e.Status);
        Assert.Equal(RefusalCode.SidExpired, e.Code);

        var stale = await login.InitAsync();
        _now += 121_000;
        Assert.Equal("expired", (await login.PollAsync(stale.Sid)).State);
    }

    [Fact]
    public async Task CustomTtlIsHonoured()
    {
        var login = Login(b => b.Ttl = TimeSpan.FromSeconds(30));
        var init = await login.InitAsync();
        Assert.Equal(30_000, init.TtlMs);
        _now += 29_000;
        Assert.Equal("new", (await login.PollAsync(init.Sid)).State);
        _now += 2_000;
        Assert.Equal("expired", (await login.PollAsync(init.Sid)).State);
    }

    [Fact]
    public async Task CancelsFromSameSenderOnlyVisibleOneMoreTtl()
    {
        var login = Login();
        var app = new FakeApp(login.ServerAddress);
        var other = new FakeApp(login.ServerAddress);
        var init = await login.InitAsync();
        app.CodeFrom(await login.HandleEnvelopeAsync(app.Request(init.Sid)), init.Sid);

        Assert.Equal(409, (await Assert.ThrowsAsync<LoginException>(() => login.HandleEnvelopeAsync(other.Cancel(init.Sid)))).Status);
        Assert.IsType<EnvelopeReply.Cancelled>(await login.HandleEnvelopeAsync(app.Cancel(init.Sid)));
        Assert.Equal("cancelled", (await login.PollAsync(init.Sid)).State);
        _now += 125_000;
        Assert.Equal("cancelled", (await login.PollAsync(init.Sid)).State);
        _now += 120_000;
        Assert.Equal("expired", (await login.PollAsync(init.Sid)).State);
    }

    [Fact]
    public async Task RejectsForeignEnvelopesAndGarbage()
    {
        var login = Login();
        var app = new FakeApp(login.ServerAddress);
        var init = await login.InitAsync();

        var garbage = await Assert.ThrowsAsync<LoginException>(() => login.HandleEnvelopeAsync("hello"));
        Assert.Equal(RefusalCode.BadEnvelope, garbage.Code);

        var otherServer = Identity.DeriveIdentityKeys(Identity.GenerateMnemonic());
        var foreign = Envelope.Encrypt(app.Keys, otherServer.Address, "", SkLogin.LoginMeta(Target, "sk-login", init.Sid));
        Assert.Equal(RefusalCode.BadEnvelope, (await Assert.ThrowsAsync<LoginException>(() => login.HandleEnvelopeAsync(foreign))).Code);

        var otherTarget = new FakeApp(login.ServerAddress, "another");
        Assert.Equal(RefusalCode.BadMeta, (await Assert.ThrowsAsync<LoginException>(() => login.HandleEnvelopeAsync(otherTarget.Request(init.Sid)))).Code);

        var noMeta = Envelope.Encrypt(app.Keys, login.ServerAddress, "hi");
        Assert.Equal(RefusalCode.BadMeta, (await Assert.ThrowsAsync<LoginException>(() => login.HandleEnvelopeAsync(noMeta))).Code);

        var badVersion = Envelope.Encrypt(app.Keys, login.ServerAddress, "", "{\"type\":\"sk-login\",\"data\":{\"target\":\"" + Target + "\",\"v\":2,\"sid\":\"" + init.Sid + "\"}}");
        Assert.Equal(RefusalCode.BadMeta, (await Assert.ThrowsAsync<LoginException>(() => login.HandleEnvelopeAsync(badVersion))).Code);

        var unknownType = Envelope.Encrypt(app.Keys, login.ServerAddress, "", SkLogin.LoginMeta(Target, "sk-data", init.Sid));
        Assert.Equal(RefusalCode.BadMeta, (await Assert.ThrowsAsync<LoginException>(() => login.HandleEnvelopeAsync(unknownType))).Code);

        var unknownSid = Envelope.Encrypt(app.Keys, login.ServerAddress, "", SkLogin.LoginMeta(Target, "sk-login", "nope"));
        Assert.Equal(RefusalCode.SidExpired, (await Assert.ThrowsAsync<LoginException>(() => login.HandleEnvelopeAsync(unknownSid))).Code);
    }

    [Fact]
    public async Task WorksThroughJsonRoundTrippingStore()
    {
        var login = Login(b => b.Store = new JsonPendingStore());
        var app = new FakeApp(login.ServerAddress);
        var init = await login.InitAsync(new RequestContext("1.2.3.4", "UA", "macOS"));
        var code = app.CodeFrom(await login.HandleEnvelopeAsync(app.Request(init.Sid)), init.Sid);
        Assert.IsType<EnvelopeReply.CodeAccepted>(await login.HandleEnvelopeAsync(app.Code(init.Sid, code)));
        var poll = await login.PollAsync(init.Sid);
        Assert.Equal("authenticated", poll.State);
        Assert.Equal("user:" + app.Keys.Address, poll.User);
    }

    [Fact]
    public async Task ReportsEveryNewStateWithoutTheUserAndAFailingHookFailsNothing()
    {
        var seen = new List<LoginStateEvent>();
        var store = new MemoryPendingStore<string>(() => _now);
        var login = Login(b =>
        {
            b.Store = store;
            b.OnState = async change =>
            {
                // The change is stored by the time the hook runs.
                Assert.Equal(change.State, SkLogin.StateName((await store.GetAsync(change.Sid))!.State));
                seen.Add(change);
                throw new InvalidOperationException("the bus is down");
            };
        });
        var app = new FakeApp(login.ServerAddress);
        var init = await login.InitAsync();
        var code = app.CodeFrom(await login.HandleEnvelopeAsync(app.Request(init.Sid)), init.Sid);
        // A wrong code changes the entry, not the state: nothing to report.
        await Assert.ThrowsAsync<LoginException>(() => login.HandleEnvelopeAsync(app.Code(init.Sid, "000000")));
        Assert.IsType<EnvelopeReply.CodeAccepted>(await login.HandleEnvelopeAsync(app.Code(init.Sid, code)));
        var cancelled = await login.InitAsync();
        await login.HandleEnvelopeAsync(app.Request(cancelled.Sid));
        await login.HandleEnvelopeAsync(app.Cancel(cancelled.Sid));

        Assert.Equal(
            new[]
            {
                new LoginStateEvent(init.Sid, "challenged"), new LoginStateEvent(init.Sid, "authenticated"),
                new LoginStateEvent(cancelled.Sid, "challenged"), new LoginStateEvent(cancelled.Sid, "cancelled"),
            },
            seen);
        Assert.Equal("authenticated", (await login.PollAsync(init.Sid)).State);
    }

    // Several replicas over one store: requests for the same sid run together and each reads its own copy.

    private async Task<(SkLogin<string> Login, FakeApp App, string Sid, string Code)> ChallengedOnASharedStore(Action<SkLoginOptionsBuilder>? configure = null)
    {
        var login = Login(b =>
        {
            b.Store = new JsonPendingStore();
            configure?.Invoke(b);
        });
        var app = new FakeApp(login.ServerAddress);
        var init = await login.InitAsync();
        var code = app.CodeFrom(await login.HandleEnvelopeAsync(app.Request(init.Sid)), init.Sid);
        return (login, app, init.Sid, code);
    }

    [Fact]
    public async Task CountsEveryWrongCodeHoweverManyArriveTogether()
    {
        var (login, _, sid, code) = await ChallengedOnASharedStore();
        var (_, refused) = await Together.Run(12, _ => login.SubmitCodeAsync(sid, "000000"));
        var expected = Enumerable.Repeat(400, SkLogin.MaxCodeAttempts - 1).Concat(Enumerable.Repeat(404, 12 - SkLogin.MaxCodeAttempts)).Append(410).ToList();
        expected.Sort();
        Assert.Equal(expected, refused);
        // The right code no longer helps: the request is gone.
        Assert.Equal(RefusalCode.SidExpired, (await Assert.ThrowsAsync<LoginException>(() => login.SubmitCodeAsync(sid, code))).Code);
    }

    [Fact]
    public async Task TwoPhonesScanOneQrOneGetsTheChallenge()
    {
        var login = Login(b => b.Store = new JsonPendingStore());
        var phones = new[] { new FakeApp(login.ServerAddress), new FakeApp(login.ServerAddress) };
        var init = await login.InitAsync();
        var (done, refused) = await Together.Run(2, i => login.HandleEnvelopeAsync(phones[i].Request(init.Sid)));
        Assert.IsType<EnvelopeReply.Challenge>(Assert.Single(done));
        Assert.Equal(new[] { 409 }, refused);
    }

    [Fact]
    public async Task TheRightCodeAmongWrongOnesAdmitsOnceAndAsksTheServiceOnce()
    {
        var asked = 0;
        var (login, app, sid, code) = await ChallengedOnASharedStore(b => b.Access = async address =>
        {
            Interlocked.Increment(ref asked);
            await Task.Yield();
            return AccessDecision<string>.Granted("user:" + address);
        });
        var (done, refused) = await Together.Run(4, i => login.HandleEnvelopeAsync(app.Code(sid, i == 0 ? code : "000000")));
        // Whatever the order, nobody else is admitted, and a miss is 400 (before the right code) or 409 (after it).
        if (done.Count == 1) Assert.IsType<EnvelopeReply.CodeAccepted>(done[0]);
        Assert.True(done.Count <= 1);
        Assert.All(refused, status => Assert.Contains(status, new[] { 400, 409, 410, 404 }));
        Assert.True(asked <= 1);
        Assert.Equal(done.Count == 1 ? "authenticated" : refused.Contains(410) ? "expired" : "challenged", (await login.PollAsync(sid)).State);
    }

    [Fact]
    public async Task TheAppSendsItsCodeTwiceTheSecondFindsTheRequestTaken()
    {
        var (login, app, sid, code) = await ChallengedOnASharedStore();
        var (done, refused) = await Together.Run(2, _ => login.HandleEnvelopeAsync(app.Code(sid, code)));
        Assert.IsType<EnvelopeReply.CodeAccepted>(Assert.Single(done));
        Assert.Equal(new[] { 409 }, refused);
    }

    [Fact]
    public async Task OneOfSeveralPollsGetsTheSession()
    {
        var (login, app, sid, code) = await ChallengedOnASharedStore();
        await login.HandleEnvelopeAsync(app.Code(sid, code));
        var (polls, _) = await Together.Run(5, _ => login.PollAsync(sid));
        Assert.Equal("user:" + app.Keys.Address, Assert.Single(polls, poll => poll.State == "authenticated").User);
        Assert.Equal(4, polls.Count(poll => poll.State == "expired" && poll.User is null));
    }

    [Fact]
    public async Task TheCodeTypedInTwoTabsOpensOneSession()
    {
        var (login, app, sid, code) = await ChallengedOnASharedStore();
        var (users, refused) = await Together.Run(2, _ => login.SubmitCodeAsync(sid, code));
        Assert.Equal("user:" + app.Keys.Address, Assert.Single(users));
        Assert.Equal(new[] { 404 }, refused);
    }
}

public class ContextTests
{
    [Fact]
    public void ParsesCommonUserAgents()
    {
        Assert.Equal(("Chrome", "macOS"), Context.ParseUserAgent("Mozilla/5.0 (Macintosh; Intel Mac OS X 10_15_7) AppleWebKit/537.36 (KHTML, like Gecko) Chrome/140.0.0.0 Safari/537.36"));
        Assert.Equal(("Safari", "iOS"), Context.ParseUserAgent("Mozilla/5.0 (iPhone; CPU iPhone OS 18_0 like Mac OS X) AppleWebKit/605.1.15 (KHTML, like Gecko) Version/18.0 Mobile/15E148 Safari/604.1"));
        Assert.Equal(("Firefox", "Windows"), Context.ParseUserAgent("Mozilla/5.0 (Windows NT 10.0; Win64; x64; rv:130.0) Gecko/20100101 Firefox/130.0"));
        Assert.Equal(("Yandex Browser", "Android"), Context.ParseUserAgent("Mozilla/5.0 (Linux; Android 14) AppleWebKit/537.36 (KHTML, like Gecko) Chrome/128.0.0.0 YaBrowser/24.10 Mobile Safari/537.36"));
        Assert.Equal(("Chrome", "Windows"), Context.ParseUserAgent("Mozilla/5.0 (Macintosh) Chrome/140", "Windows"));
        Assert.Equal((null, null), Context.ParseUserAgent("curl/8.0"));
    }

    [Fact]
    public void TakesLastForwardedForAndStripsIpv6Prefix()
    {
        Assert.Equal("8.8.8.8", Context.ClientIp("1.1.1.1, 8.8.8.8", "10.0.0.1"));
        Assert.Equal("10.0.0.1", Context.ClientIp(null, "::ffff:10.0.0.1"));
        Assert.Equal("::1", Context.ClientIp("", "::1"));
        // Behind two proxies: the browser sent "6.6.6.6" itself, the balancer appended the browser, the ingress the balancer.
        const string chain = "6.6.6.6, 2.2.2.2, 10.0.0.1";
        Assert.Equal("2.2.2.2", Context.ClientIp(chain, "10.0.0.2", 2));
        Assert.Equal("10.0.0.1", Context.ClientIp(chain, "10.0.0.2"));
        // A chain shorter than the number of proxies: nothing in it came from the client.
        Assert.Equal("2.2.2.2", Context.ClientIp("2.2.2.2", "10.0.0.2", 2));
        Assert.Equal("10.0.0.2", Context.ClientIp(null, "10.0.0.2", 2));
        Assert.Equal("2.2.2.2", Context.FromHeaders(n => n == "x-forwarded-for" ? chain : null, "10.0.0.2", proxies: 2).Ip);
        var ctx = Context.FromHeaders(n => n switch { "x-forwarded-for" => "9.9.9.9", "user-agent" => "UA", "sec-ch-ua-platform" => "\"macOS\"", _ => null }, "127.0.0.1");
        Assert.Equal(new RequestContext("9.9.9.9", "UA", "macOS"), ctx);
        Assert.Equal("127.0.0.1", Context.FromHeaders(n => n == "x-forwarded-for" ? "9.9.9.9" : null, "127.0.0.1", trustForwarded: false).Ip);
    }

    [Fact]
    public void LangFromAcceptLanguage()
    {
        Assert.Equal(Lang.Ru, Messages.LangFromAcceptLanguage("ru-RU,ru;q=0.9,en;q=0.8"));
        Assert.Equal(Lang.En, Messages.LangFromAcceptLanguage("en-US,ru"));
        Assert.Equal(Lang.En, Messages.LangFromAcceptLanguage(null));
    }
}

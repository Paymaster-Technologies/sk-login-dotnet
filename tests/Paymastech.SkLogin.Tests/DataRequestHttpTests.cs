using System.Net;
using System.Net.Http.Json;
using System.Text;
using System.Text.Json;
using Microsoft.AspNetCore.Builder;
using Microsoft.AspNetCore.Hosting;
using Microsoft.AspNetCore.TestHost;
using Microsoft.Extensions.DependencyInjection;
using Microsoft.Extensions.Hosting;
using Paymastech.SkLogin.AspNetCore;
using Paymastech.SkLogin.Crypto;

namespace Paymastech.SkLogin.Tests;

/// <summary>Data requests over HTTP: the app's POST /sk/request, the page's request/init and request/status,
/// and the same application mounted below the root of its host.</summary>
public sealed class DataRequestHttpTests
{
    private sealed record User(string Address);

    private static readonly Dictionary<string, string> Card = new() { ["holder"] = "IVAN IVANOV", ["pan"] = "4111 1111 1111 1111", ["exp"] = "12/29" };

    /// <summary>A running application: Site as given, optionally under a path base, with or without data requests.
    /// The page session is the "page" cookie.</summary>
    private sealed class Stand : IAsyncDisposable
    {
        public required IHost Host { get; init; }
        public required HttpClient Client { get; init; }
        public required SkLoginService<User> Sk { get; init; }
        public required string Site { get; init; }
        public IdentityKeys Phone { get; } = Identity.DeriveIdentityKeys(Identity.GenerateMnemonic());

        public static async Task<Stand> StartAsync(string site = "demo.example", string? pathBase = null, bool dataRequest = true, bool testMode = false, Action<SkLoginServiceOptions<User>>? configure = null)
        {
            var host = await new HostBuilder()
                .ConfigureWebHost(web => web.UseTestServer().ConfigureServices(services =>
                {
                    services.AddRouting();
                    services.AddSkLogin<User>(o =>
                    {
                        o.Mnemonic = string.Join(' ', Identity.GenerateMnemonic());
                        o.Target = new SkLoginTarget { Site = site };
                        o.Access = address => ValueTask.FromResult(AccessDecision<User>.Granted(new User(address)));
                        if (dataRequest)
                        {
                            o.DataRequest = new SkDataRequestServiceOptions
                            {
                                Owner = http => ValueTask.FromResult(http.Request.Cookies.TryGetValue("page", out var token) ? SkDataRequest.OwnerKey(token) : null),
                                // What the data is for, from the session: the app shows it before the browser context.
                                Items = (http, kind) => ValueTask.FromResult<IReadOnlyList<ContextItem>?>(
                                    kind == Kinds.CardDetails ? new[] { new ContextItem("Order", "#" + http.Request.Cookies["page"]) } : null),
                                TestMode = testMode,
                            };
                        }
                        configure?.Invoke(o);
                    });
                }).Configure(app =>
                {
                    if (pathBase is not null) app.UsePathBase(pathBase);
                    app.UseRouting();
                    app.UseEndpoints(e => e.MapSkLogin<User>("/api/sk"));
                }))
                .StartAsync();
            return new Stand
            {
                Host = host,
                Client = host.GetTestClient(),
                Sk = host.Services.GetRequiredService<SkLoginService<User>>(),
                Site = host.Services.GetRequiredService<SkLoginService<User>>().Core.Target,
            };
        }

        public async ValueTask DisposeAsync()
        {
            Client.Dispose();
            await Host.StopAsync();
            Host.Dispose();
        }

        /// <summary>A request from the page: <paramref name="session"/> is its cookie, null is a page without a session.</summary>
        public Task<HttpResponseMessage> Page(HttpMethod method, string path, string? session, object? json = null, string? forwardedFor = null)
        {
            var req = new HttpRequestMessage(method, path);
            if (session is not null) req.Headers.Add("Cookie", $"page={session}");
            if (forwardedFor is not null) req.Headers.Add("X-Forwarded-For", forwardedFor);
            if (json is not null) req.Content = JsonContent.Create(json);
            return Client.SendAsync(req);
        }

        /// <summary>What the app does: POST the envelope to https://&lt;site&gt;/sk/request; <paramref name="path"/> is the path part of that URL.</summary>
        public Task<HttpResponseMessage> Post(string path, string meta, string text = "", string? acceptLanguage = null)
        {
            var req = new HttpRequestMessage(HttpMethod.Post, path)
            {
                Content = new StringContent(Envelope.Encrypt(Phone, Sk.ServerAddress, text, meta), Encoding.UTF8, "text/plain"),
            };
            if (acceptLanguage is not null) req.Headers.AcceptLanguage.ParseAdd(acceptLanguage);
            return Client.SendAsync(req);
        }

        public string Meta(string type, string sid, string kind, string? code = null, int challenge = 1, bool masked = false) =>
            SkDataRequest.RequestMeta(Site, type, sid, kind, Kinds.All[kind], code, challenge, masked);
    }

    private static async Task<JsonElement> Json(HttpResponseMessage r) => JsonDocument.Parse(await r.Content.ReadAsStringAsync()).RootElement;

    private static void AssertNoStore(HttpResponseMessage r) => Assert.Equal("no-store", r.Headers.CacheControl?.ToString());

    /// <summary>The whole exchange as the app and the page see it; <paramref name="root"/> is where the application is mounted.</summary>
    private static async Task FullFlow(Stand stand, string root)
    {
        var initRes = await stand.Page(HttpMethod.Post, $"{root}/api/sk/request/init", "session-a", new { kind = "card-details", fields = new[] { "exp", "pan", "holder" } });
        Assert.Equal(HttpStatusCode.OK, initRes.StatusCode);
        AssertNoStore(initRes);
        var init = await Json(initRes);
        var sid = init.GetProperty("sid").GetString()!;
        Assert.Equal("card-details", init.GetProperty("kind").GetString());
        Assert.Equal(new[] { "holder", "pan", "exp" }, init.GetProperty("fields").EnumerateArray().Select(f => f.GetString()));
        var payloadUrl = init.GetProperty("payloadUrl").GetString()!;
        Assert.StartsWith($"https://secretkeeper.net/request?v=1&sid={sid}&site={stand.Site}&address={stand.Sk.ServerAddress}", payloadUrl);
        Assert.EndsWith("&kind=card-details&fields=holder,pan,exp", payloadUrl);
        Assert.StartsWith("sk://request?", init.GetProperty("schemeUrl").GetString());
        Assert.Contains("<svg", init.GetProperty("qrSvg").GetString());
        Assert.Equal(120_000, init.GetProperty("ttlMs").GetInt64());
        Assert.Equal(120_000, init.GetProperty("expiresInMs").GetInt64());

        var fresh = await Json(await stand.Page(HttpMethod.Get, $"{root}/api/sk/request/status?sid={sid}", "session-a"));
        Assert.Equal("new", fresh.GetProperty("state").GetString());
        Assert.InRange(fresh.GetProperty("expiresInMs").GetInt64(), 1, 120_000);

        var challengeRes = await stand.Post($"{root}/sk/request", stand.Meta("sk-data-request", sid, "card-details", challenge: 2));
        Assert.Equal(HttpStatusCode.OK, challengeRes.StatusCode);
        Assert.StartsWith("text/plain", challengeRes.Content.Headers.ContentType!.ToString());
        AssertNoStore(challengeRes);
        var content = Envelope.Decrypt(stand.Phone.X25519Private, await challengeRes.Content.ReadAsStringAsync());
        var meta = JsonDocument.Parse(content.Meta!).RootElement;
        Assert.Equal("sk-data-challenge", meta.GetProperty("type").GetString());
        Assert.Equal(stand.Site, meta.GetProperty("data").GetProperty("target").GetString());
        var challenge = JsonDocument.Parse(content.Text).RootElement;
        var code = challenge.GetProperty("code").GetString()!;
        var items = challenge.GetProperty("items").EnumerateArray().Select(i => (i.GetProperty("name").GetString(), i.GetProperty("value").GetString())).ToList();
        Assert.Equal(("Order", "#session-a"), items[0]);
        Assert.Equal("Browser", items[^1].Item1);

        Assert.Equal("challenged", (await Json(await stand.Page(HttpMethod.Get, $"{root}/api/sk/request/status?sid={sid}", "session-a"))).GetProperty("state").GetString());

        // The app sends the whole card with its CVV: the page asked for three keys and gets exactly them.
        var record = new Dictionary<string, string>(Card) { ["cvv"] = "123", ["billingAddress"] = "Lenina 1" };
        var dataRes = await stand.Post($"{root}/sk/request", stand.Meta("sk-data", sid, "card-details", code), JsonSerializer.Serialize(record));
        Assert.Equal(HttpStatusCode.NoContent, dataRes.StatusCode);
        AssertNoStore(dataRes);

        // Another session does not see the request and does not burn the values.
        Assert.Equal("expired", (await Json(await stand.Page(HttpMethod.Get, $"{root}/api/sk/request/status?sid={sid}", "session-b"))).GetProperty("state").GetString());

        var filledRes = await stand.Page(HttpMethod.Get, $"{root}/api/sk/request/status?sid={sid}", "session-a");
        AssertNoStore(filledRes);
        var filled = await Json(filledRes);
        Assert.Equal("filled", filled.GetProperty("state").GetString());
        Assert.Equal(Card, filled.GetProperty("values").EnumerateObject().ToDictionary(p => p.Name, p => p.Value.GetString()!));
        Assert.Equal(stand.Phone.Address, filled.GetProperty("sender").GetString());
        Assert.True(filled.GetProperty("filledAt").GetInt64() > 0);
        // Real values carry no mark.
        Assert.False(filled.TryGetProperty("masked", out _));

        // Once: the request is wiped.
        var again = await Json(await stand.Page(HttpMethod.Get, $"{root}/api/sk/request/status?sid={sid}", "session-a"));
        Assert.Equal("expired", again.GetProperty("state").GetString());
        Assert.False(again.TryGetProperty("values", out _));
    }

    [Fact]
    public async Task FullFlowThroughHttp()
    {
        await using var stand = await Stand.StartAsync();
        await FullFlow(stand, "");
        var target = await Json(await stand.Client.GetAsync("/api/sk/target"));
        Assert.Equal("https://demo.example/sk/login", target.GetProperty("url").GetString());
        Assert.Equal("https://demo.example/sk/request", target.GetProperty("requestUrl").GetString());
    }

    [Fact]
    public async Task ApplicationBelowTheRootOfTheHostServesTheSiteWithAPath()
    {
        // An IIS virtual application or UsePathBase: the routes mapped at the root of the application
        // answer under its path, which is exactly where the app posts for site=demo.example/my_application.
        await using var stand = await Stand.StartAsync("Demo.Example/my_application", "/my_application");
        Assert.Equal("demo.example/my_application", stand.Site);
        await FullFlow(stand, "/my_application");

        var target = await Json(await stand.Client.GetAsync("/my_application/api/sk/target"));
        Assert.Equal("demo.example/my_application", target.GetProperty("id").GetString());
        Assert.Equal("demo.example/my_application", target.GetProperty("site").GetString());
        Assert.Equal("https://demo.example/my_application/sk/login", target.GetProperty("url").GetString());
        Assert.Equal("https://demo.example/my_application/sk/request", target.GetProperty("requestUrl").GetString());

        // Sign-in goes the same way: the QR names the site with its path, the envelope comes to <path>/sk/login.
        var init = await Json(await stand.Client.PostAsync("/my_application/api/sk/init", null));
        var sid = init.GetProperty("sid").GetString()!;
        Assert.Contains($"&site=demo.example/my_application&address={stand.Sk.ServerAddress}", init.GetProperty("payloadUrl").GetString());
        var login = await stand.Post("/my_application/sk/login", SkLogin.LoginMeta(stand.Site, "sk-login", sid));
        Assert.Equal(HttpStatusCode.OK, login.StatusCode);

        // An app that knows only the host names another service: its envelope is refused.
        var next = (await Json(await stand.Client.PostAsync("/my_application/api/sk/init", null))).GetProperty("sid").GetString()!;
        var bare = await stand.Post("/my_application/sk/login", SkLogin.LoginMeta("demo.example", "sk-login", next));
        Assert.Equal(HttpStatusCode.BadRequest, bare.StatusCode);
        Assert.Equal("bad-meta", (await Json(bare)).GetProperty("error").GetString());
    }

    [Fact]
    public async Task TestModeAsksTheAppForMaskedValuesAndMarksThemForThePage()
    {
        // A stand of an integrator: the QR carries mode=test, the app masks the values and says so in meta.
        await using var stand = await Stand.StartAsync(testMode: true);
        Assert.True(stand.Sk.Request!.TestMode);
        var init = await Json(await stand.Page(HttpMethod.Post, "/api/sk/request/init", "session-a", new { kind = "card-details", fields = new[] { "pan", "exp" } }));
        var sid = init.GetProperty("sid").GetString()!;
        Assert.Equal(
            $"https://secretkeeper.net/request?v=1&sid={sid}&site=demo.example&address={stand.Sk.ServerAddress}&kind=card-details&fields=pan,exp&mode=test",
            init.GetProperty("payloadUrl").GetString());
        Assert.EndsWith("&mode=test", init.GetProperty("schemeUrl").GetString());

        var challengeRes = await stand.Post("/sk/request", stand.Meta("sk-data-request", sid, "card-details", masked: true));
        var code = Envelope.Decrypt(stand.Phone.X25519Private, await challengeRes.Content.ReadAsStringAsync()).Text.Trim();
        var values = new Dictionary<string, string> { ["pan"] = "41** **** **** **11", ["exp"] = "1*/*9" };
        var dataRes = await stand.Post("/sk/request", stand.Meta("sk-data", sid, "card-details", code, masked: true), JsonSerializer.Serialize(values));
        Assert.Equal(HttpStatusCode.NoContent, dataRes.StatusCode);

        var filled = await Json(await stand.Page(HttpMethod.Get, $"/api/sk/request/status?sid={sid}", "session-a"));
        Assert.Equal("filled", filled.GetProperty("state").GetString());
        Assert.Equal(values, filled.GetProperty("values").EnumerateObject().ToDictionary(p => p.Name, p => p.Value.GetString()!));
        Assert.True(filled.GetProperty("masked").GetBoolean());
    }

    [Fact]
    public async Task WithoutTheOptionTheRoutesAnswerNotConfigured()
    {
        await using var stand = await Stand.StartAsync(dataRequest: false);
        Assert.Null(stand.Sk.Request);
        foreach (var res in new[]
                 {
                     await stand.Page(HttpMethod.Post, "/api/sk/request/init", "session-a", new { kind = "card-details" }),
                     await stand.Page(HttpMethod.Get, "/api/sk/request/status?sid=x", "session-a"),
                     await stand.Post("/sk/request", stand.Meta("sk-data-request", "x", "card-details")),
                 })
        {
            Assert.Equal(HttpStatusCode.NotFound, res.StatusCode);
            Assert.Equal("not-configured", (await Json(res)).GetProperty("error").GetString());
        }
        // The description does not promise an endpoint the service does not serve.
        var target = await Json(await stand.Client.GetAsync("/api/sk/target"));
        Assert.False(target.TryGetProperty("requestUrl", out _));
        Assert.Equal("https://demo.example/sk/login", target.GetProperty("url").GetString());
    }

    [Fact]
    public async Task PageRoutesNeedASessionAndAValidRequest()
    {
        await using var stand = await Stand.StartAsync();

        var noSession = await stand.Page(HttpMethod.Post, "/api/sk/request/init", null, new { kind = "card-details" });
        Assert.Equal(HttpStatusCode.Unauthorized, noSession.StatusCode);
        Assert.Equal("unauthorized", (await Json(noSession)).GetProperty("error").GetString());
        Assert.Equal(HttpStatusCode.Unauthorized, (await stand.Page(HttpMethod.Get, "/api/sk/request/status?sid=x", null)).StatusCode);

        foreach (var body in new object[] { new { kind = "passport" }, new { kind = 5 }, new { fields = new[] { "pan" } } })
        {
            var res = await stand.Page(HttpMethod.Post, "/api/sk/request/init", "session-a", body);
            Assert.Equal(HttpStatusCode.BadRequest, res.StatusCode);
            Assert.Equal("bad-kind", (await Json(res)).GetProperty("error").GetString());
        }
        // No body and a body that is not JSON read as a request without kind.
        Assert.Equal(HttpStatusCode.BadRequest, (await stand.Page(HttpMethod.Post, "/api/sk/request/init", "session-a")).StatusCode);
        var text = new HttpRequestMessage(HttpMethod.Post, "/api/sk/request/init") { Content = new StringContent("kind=card-details", Encoding.UTF8, "text/plain") };
        text.Headers.Add("Cookie", "page=session-a");
        Assert.Equal("bad-kind", (await Json(await stand.Client.SendAsync(text))).GetProperty("error").GetString());

        foreach (var fields in new object?[] { new[] { "cvv" }, new[] { "pan", "cvv" }, "pan", new[] { 1 }, null })
        {
            var res = await stand.Page(HttpMethod.Post, "/api/sk/request/init", "session-a", new Dictionary<string, object?> { ["kind"] = "card-details", ["fields"] = fields });
            Assert.Equal(HttpStatusCode.BadRequest, res.StatusCode);
            Assert.Equal("bad-fields", (await Json(res)).GetProperty("error").GetString());
        }

        // No list and an empty list ask for the whole dictionary; the link names no set.
        foreach (var body in new object[] { new { kind = "card-details" }, new { kind = "card-details", fields = Array.Empty<string>() } })
        {
            var init = await Json(await stand.Page(HttpMethod.Post, "/api/sk/request/init", "session-a", body));
            Assert.Equal(4, init.GetProperty("fields").GetArrayLength());
            Assert.DoesNotContain("fields=", init.GetProperty("payloadUrl").GetString());
        }

        // An unknown sid is an expired request, as in the Node module.
        Assert.Equal("expired", (await Json(await stand.Page(HttpMethod.Get, "/api/sk/request/status", "session-a"))).GetProperty("state").GetString());
    }

    [Fact]
    public async Task AppRouteRefusesInTheRequestLanguageAndLimitsTheBody()
    {
        await using var stand = await Stand.StartAsync();
        var sid = (await Json(await stand.Page(HttpMethod.Post, "/api/sk/request/init", "session-a", new { kind = "card-details" }))).GetProperty("sid").GetString()!;

        var mismatch = await stand.Post("/sk/request", stand.Meta("sk-data-request", sid, "login-password"), acceptLanguage: "ru-RU");
        Assert.Equal(HttpStatusCode.BadRequest, mismatch.StatusCode);
        var body = await Json(mismatch);
        Assert.Equal("kind-mismatch", body.GetProperty("error").GetString());
        Assert.Equal(Messages.Ru.KindMismatch, body.GetProperty("message").GetString());

        var garbage = await stand.Client.PostAsync("/sk/request", new StringContent("hello", Encoding.UTF8, "text/plain"));
        Assert.Equal(HttpStatusCode.BadRequest, garbage.StatusCode);
        Assert.Equal("bad-envelope", (await Json(garbage)).GetProperty("error").GetString());

        // A vault record is a few kilobytes: the data route takes more than the sign-in route, but not anything.
        var big = await stand.Client.PostAsync("/sk/request", new StringContent(new string('a', 20_000), Encoding.UTF8, "text/plain"));
        Assert.Equal(HttpStatusCode.BadRequest, big.StatusCode);
        var huge = await stand.Client.PostAsync("/sk/request", new StringContent(new string('a', 70_000), Encoding.UTF8, "text/plain"));
        Assert.Equal(HttpStatusCode.RequestEntityTooLarge, huge.StatusCode);

        // Cancel on the consent sheet: 204, the page sees cancelled.
        var code = await stand.Post("/sk/request", stand.Meta("sk-data-request", sid, "card-details"));
        Assert.Equal(HttpStatusCode.OK, code.StatusCode);
        var cancelMeta = JsonSerializer.Serialize(new Dictionary<string, object> { ["type"] = "sk-data-cancel", ["data"] = new Dictionary<string, object> { ["target"] = stand.Site, ["v"] = 1, ["sid"] = sid } });
        Assert.Equal(HttpStatusCode.NoContent, (await stand.Post("/sk/request", cancelMeta)).StatusCode);
        Assert.Equal("cancelled", (await Json(await stand.Page(HttpMethod.Get, $"/api/sk/request/status?sid={sid}", "session-a"))).GetProperty("state").GetString());
    }

    [Fact]
    public async Task ClusterSetupStateEventsForAPushChannelAndTheBrowserIpBehindTwoProxies()
    {
        var events = new List<object>();
        await using var stand = await Stand.StartAsync(configure: o =>
        {
            o.OnState = change =>
            {
                events.Add(change);
                return Task.CompletedTask;
            };
            o.DataRequest!.OnState = change =>
            {
                events.Add(change);
                return Task.CompletedTask;
            };
            // A balancer, then an ingress: the browser is the second X-Forwarded-For entry from the end.
            o.TrustedProxies = 2;
            o.Describe = (ctx, _) => new[] { new ContextItem("IP", ctx.Ip) };
        });
        const string forwarded = "6.6.6.6, 2.2.2.2, 10.0.0.1";

        async Task<JsonElement> Challenge(string path, string meta)
        {
            var res = await stand.Post(path, meta);
            Assert.Equal(HttpStatusCode.OK, res.StatusCode);
            return JsonDocument.Parse(Envelope.Decrypt(stand.Phone.X25519Private, await res.Content.ReadAsStringAsync()).Text).RootElement;
        }
        static (string?, string?)[] Items(JsonElement challenge) =>
            challenge.GetProperty("items").EnumerateArray().Select(i => (i.GetProperty("name").GetString(), i.GetProperty("value").GetString())).ToArray();

        var signIn = (await Json(await stand.Page(HttpMethod.Post, "/api/sk/init", null, forwardedFor: forwarded))).GetProperty("sid").GetString()!;
        var asksToSignIn = await Challenge("/sk/login", SkLogin.LoginMeta(stand.Site, "sk-login", signIn, Context.ChallengeV2));
        Assert.Equal(new (string?, string?)[] { ("IP", "2.2.2.2") }, Items(asksToSignIn));
        var accepted = await stand.Post("/sk/login", SkLogin.LoginMeta(stand.Site, "sk-login-code", signIn), asksToSignIn.GetProperty("code").GetString()!);
        Assert.True(accepted.IsSuccessStatusCode);

        var sid = (await Json(await stand.Page(HttpMethod.Post, "/api/sk/request/init", "session-a", new { kind = "card-details" }, forwarded))).GetProperty("sid").GetString()!;
        var asksForData = await Challenge("/sk/request", stand.Meta("sk-data-request", sid, "card-details", challenge: 2));
        Assert.Equal(new (string?, string?)[] { ("Order", "#session-a"), ("IP", "2.2.2.2") }, Items(asksForData));
        var filled = await stand.Post("/sk/request", stand.Meta("sk-data", sid, "card-details", asksForData.GetProperty("code").GetString()), JsonSerializer.Serialize(Card));
        Assert.Equal(HttpStatusCode.NoContent, filled.StatusCode);

        var owner = SkDataRequest.OwnerKey("session-a");
        Assert.Equal(
            new object[]
            {
                new LoginStateEvent(signIn, "challenged"), new LoginStateEvent(signIn, "authenticated"),
                new DataStateEvent(sid, "challenged", owner), new DataStateEvent(sid, "filled", owner),
            },
            events);
        Assert.DoesNotContain("4111", JsonSerializer.Serialize(events));
    }
}

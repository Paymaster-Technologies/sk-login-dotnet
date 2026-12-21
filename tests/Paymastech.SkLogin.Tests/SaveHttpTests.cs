using System.Net;
using System.Text;
using System.Text.Json;
using Microsoft.Extensions.DependencyInjection;
using Microsoft.Extensions.Logging;
using Paymastech.SkLogin.AspNetCore;
using Paymastech.SkLogin.Crypto;

namespace Paymastech.SkLogin.Tests;

/// <summary>Saving to the vault over HTTP: the app's POST /sk/save, the page's save/init, save/status,
/// save/approve and save/decline, both ways of handing the packet over.</summary>
public sealed class SaveHttpTests
{
    private const string GiftCardJson =
        "{\"type\":\"demo.example:gift-card\",\"typeName\":\"Gift card\",\"fields\":[{\"key\":\"code\",\"name\":\"Code\",\"value\":\"7QX9-2MLD\",\"type\":\"secret\"}]}";

    private static SaveRecord GiftCard(string site) => new()
    {
        Type = site.Split('/')[0] + ":gift-card",
        TypeName = "Gift card",
        Fields = new[] { new SaveField { Key = "code", Name = "Code", Value = "7QX9-2MLD", Type = SaveFieldKind.Secret } },
    };

    /// <summary>Log lines of the application, for the one place where the save routes write to the log.</summary>
    private sealed class CapturedLog : ILoggerProvider, ILogger
    {
        public List<string> Lines { get; } = new();
        public ILogger CreateLogger(string categoryName) => this;
        public IDisposable? BeginScope<TState>(TState state) where TState : notnull => null;
        public bool IsEnabled(LogLevel logLevel) => true;

        public void Log<TState>(LogLevel logLevel, EventId eventId, TState state, Exception? exception, Func<TState, Exception?, string> formatter)
        {
            lock (Lines) Lines.Add($"{logLevel}: {formatter(state, exception)}");
        }

        public void Dispose()
        {
        }
    }

    /// <summary>The service of the tests: the page session is the "page" cookie; a page of a person signed in
    /// through Secret Keeper also has the "address" cookie. What to hand over is named by {sample} of the page.</summary>
    private static Task<Stand> StartAsync(string site = "demo.example", string? pathBase = null, bool offer = true, List<SaveStateEvent>? events = null, CapturedLog? log = null) =>
        Stand.StartAsync(site, pathBase, dataRequest: false, configure: o => o.Save = new SkSaveServiceOptions
        {
            Owner = http => ValueTask.FromResult(http.Request.Cookies.TryGetValue("page", out var token) ? SkDataRequest.OwnerKey(token) : null),
            Offer = !offer
                ? null
                : (http, payload) =>
                {
                    var sample = payload.ValueKind == JsonValueKind.Object && payload.TryGetProperty("sample", out var name) ? name.GetString() : null;
                    var host = o.Target!.Site!.Split('/')[0].ToLowerInvariant();
                    IReadOnlyList<SaveRecord>? records = sample switch
                    {
                        "gift-card" => new[] { GiftCard(host) },
                        // A password of the site itself: the host of the sender, whatever path the application has.
                        "password" => new[]
                        {
                            new SaveRecord
                            {
                                Type = "login-password", TypeName = "Password",
                                Fields = new[] { new SaveField { Key = "site", Name = "Site", Value = $"https://{host}/account" }, new SaveField { Key = "password", Name = "Password", Value = "p@ss-of-the-test" } },
                            },
                        },
                        // What the app would refuse: a password "of the bank".
                        "foreign" => new[]
                        {
                            new SaveRecord
                            {
                                Type = "login-password", TypeName = "Password",
                                Fields = new[] { new SaveField { Key = "site", Name = "Site", Value = "bank.example" }, new SaveField { Key = "password", Name = "Password", Value = "p@ss-of-the-test" } },
                            },
                        },
                        _ => null,
                    };
                    http.Request.Cookies.TryGetValue("address", out var address);
                    return ValueTask.FromResult(records is null ? null : new SaveOffer(records, address, new[] { new ContextItem("Order", "#" + http.Request.Cookies["page"]) }));
                },
            OnState = change =>
            {
                events?.Add(change);
                return Task.CompletedTask;
            },
        }, services: log is null ? null : container => container.AddLogging(logging => logging.AddProvider(log)));

    private static async Task<JsonElement> Json(HttpResponseMessage r) => JsonDocument.Parse(await r.Content.ReadAsStringAsync()).RootElement;

    private static async Task<string> Error(HttpResponseMessage r, HttpStatusCode status)
    {
        Assert.Equal(status, r.StatusCode);
        AssertNoStore(r);
        return (await Json(r)).GetProperty("error").GetString()!;
    }

    private static void AssertNoStore(HttpResponseMessage r) => Assert.Equal("no-store", r.Headers.CacheControl?.ToString());

    private static Task<HttpResponseMessage> Envelope_(Stand stand, string root, string type, string sid, string? code = null, int challenge = 1, int? saved = null, string? lang = null) =>
        stand.Post($"{root}/sk/save", SkSave.SaveMeta(stand.Site, type, sid, code, challenge, saved), acceptLanguage: lang);

    /// <summary>What the app gets in a 200 text/plain answer: the text and meta.data of an envelope of the server.</summary>
    private static async Task<(string Text, JsonElement Data)> Open(Stand stand, HttpResponseMessage res, string type, string sid)
    {
        Assert.Equal(HttpStatusCode.OK, res.StatusCode);
        Assert.StartsWith("text/plain", res.Content.Headers.ContentType!.ToString());
        AssertNoStore(res);
        var armored = await res.Content.ReadAsStringAsync();
        Assert.Equal(stand.Sk.ServerAddress, Envelope.SenderAddress(Envelope.ExtractArmor(armored)));
        var content = Envelope.Decrypt(stand.Phone.X25519Private, armored);
        var meta = JsonDocument.Parse(content.Meta!).RootElement;
        Assert.Equal(type, meta.GetProperty("type").GetString());
        Assert.Equal(stand.Site, meta.GetProperty("data").GetProperty("target").GetString());
        Assert.Equal(sid, meta.GetProperty("data").GetProperty("sid").GetString());
        return (content.Text, meta.GetProperty("data"));
    }

    private static async Task<JsonElement> Status(Stand stand, string root, string sid, string? session = "session-a") =>
        await Json(await stand.Page(HttpMethod.Get, $"{root}/api/sk/save/status?sid={sid}", session));

    /// <summary>The person is signed in through Secret Keeper: the request is bound to the address, the packet
    /// goes to it at once. <paramref name="root"/> is where the application is mounted.</summary>
    private static async Task BoundFlow(Stand stand, string root, string sample, Action<string> packet)
    {
        var initRes = await stand.Page(HttpMethod.Post, $"{root}/api/sk/save/init", "session-a", new { sample }, address: stand.Phone.Address);
        Assert.Equal(HttpStatusCode.OK, initRes.StatusCode);
        AssertNoStore(initRes);
        var init = await Json(initRes);
        var sid = init.GetProperty("sid").GetString()!;
        Assert.Equal($"https://secretkeeper.net/save?v=1&sid={sid}&site={stand.Site}&address={stand.Sk.ServerAddress}", init.GetProperty("payloadUrl").GetString());
        Assert.Equal($"sk://save?v=1&sid={sid}&site={stand.Site}&address={stand.Sk.ServerAddress}", init.GetProperty("schemeUrl").GetString());
        Assert.Equal((1, true), (init.GetProperty("count").GetInt32(), init.GetProperty("bound").GetBoolean()));
        Assert.Contains("<svg", init.GetProperty("qrSvg").GetString());
        Assert.Equal((120_000, 120_000), (init.GetProperty("ttlMs").GetInt64(), init.GetProperty("expiresInMs").GetInt64()));
        Assert.True(init.GetProperty("expiresAt").GetInt64() > 0);

        var fresh = await Status(stand, root, sid);
        Assert.Equal("new", fresh.GetProperty("state").GetString());
        Assert.InRange(fresh.GetProperty("expiresInMs").GetInt64(), 1, 120_000);

        var (challenge, data) = await Open(stand, await Envelope_(stand, root, "sk-save-request", sid, challenge: 2), "sk-save-challenge", sid);
        Assert.Equal(2, data.GetProperty("challenge").GetInt32());
        var asked = JsonDocument.Parse(challenge).RootElement;
        var code = asked.GetProperty("code").GetString()!;
        var items = asked.GetProperty("items").EnumerateArray().Select(i => (i.GetProperty("name").GetString(), i.GetProperty("value").GetString())).ToList();
        Assert.Equal(("Order", "#session-a"), items[0]);
        Assert.Equal("Browser", items[^1].Item1);
        Assert.Equal("challenged", (await Status(stand, root, sid)).GetProperty("state").GetString());

        // The packet at once, as the answer to the claim.
        var (text, _) = await Open(stand, await Envelope_(stand, root, "sk-save-claim", sid, code), "sk-save", sid);
        packet(text);
        SavePacket.Check(text, stand.Site);
        var delivered = await Status(stand, root, sid);
        Assert.Equal(("delivered", stand.Phone.Address), (delivered.GetProperty("state").GetString(), delivered.GetProperty("sender").GetString()));
        Assert.False(delivered.TryGetProperty("code", out _));

        // Another session does not see the request.
        Assert.Equal("expired", (await Status(stand, root, sid, "session-b")).GetProperty("state").GetString());

        var done = await Envelope_(stand, root, "sk-save-done", sid, saved: 1);
        Assert.Equal(HttpStatusCode.NoContent, done.StatusCode);
        AssertNoStore(done);
        var saved = await Status(stand, root, sid);
        Assert.Equal(("saved", stand.Phone.Address, 1), (saved.GetProperty("state").GetString(), saved.GetProperty("sender").GetString(), saved.GetProperty("saved").GetInt32()));
        Assert.False(saved.TryGetProperty("expiresInMs", out _));
    }

    [Fact]
    public async Task TheBoundAddressGetsThePacketAtOnce()
    {
        var events = new List<SaveStateEvent>();
        await using var stand = await StartAsync(events: events);
        await BoundFlow(stand, "", "gift-card", text => Assert.Equal("{\"v\":1,\"records\":[" + GiftCardJson + "]}", text));
        var owner = SkDataRequest.OwnerKey("session-a");
        Assert.Equal(new[] { "challenged", "delivered", "saved" }, events.Select(e => e.State));
        Assert.All(events, e => Assert.Equal(owner, e.Owner));
        Assert.DoesNotContain("7QX9", JsonSerializer.Serialize(events));
    }

    [Fact]
    public async Task AnApplicationBelowTheRootOfTheHostServesTheSiteWithAPath()
    {
        // The app posts to https://demo.example/my_application/sk/save; a password names the host alone.
        await using var stand = await StartAsync("Demo.Example/my_application", "/my_application");
        Assert.Equal("demo.example/my_application", stand.Site);
        await BoundFlow(stand, "/my_application", "password", text =>
            Assert.Equal("https://demo.example/account", JsonDocument.Parse(text).RootElement.GetProperty("records")[0].GetProperty("fields")[0].GetProperty("value").GetString()));
    }

    [Fact]
    public async Task APageWithoutABoundAddressShowsTheCodeAndConfirms()
    {
        var events = new List<SaveStateEvent>();
        await using var stand = await StartAsync(events: events);
        var init = await Json(await stand.Page(HttpMethod.Post, "/api/sk/save/init", "session-a", new { sample = "gift-card" }));
        var sid = init.GetProperty("sid").GetString()!;
        Assert.False(init.GetProperty("bound").GetBoolean());
        var (code, _) = await Open(stand, await Envelope_(stand, "", "sk-save-request", sid), "sk-save-challenge", sid);

        // The claim is accepted, the page has not confirmed: 202 with no body, and again on a repeat.
        for (var i = 0; i < 2; i++)
        {
            var waiting = await Envelope_(stand, "", "sk-save-claim", sid, code);
            Assert.Equal(HttpStatusCode.Accepted, waiting.StatusCode);
            AssertNoStore(waiting);
            Assert.Equal(string.Empty, await waiting.Content.ReadAsStringAsync());
        }
        // The page shows the same code and the address that asks.
        var shown = await Status(stand, "", sid);
        Assert.Equal(("waiting", code, stand.Phone.Address), (shown.GetProperty("state").GetString(), shown.GetProperty("code").GetString(), shown.GetProperty("sender").GetString()));
        Assert.InRange(shown.GetProperty("expiresInMs").GetInt64(), 1, 120_000);
        // Not to another session.
        var other = await Status(stand, "", sid, "session-b");
        Assert.Equal("expired", other.GetProperty("state").GetString());
        Assert.False(other.TryGetProperty("code", out _));

        // Only the session that opened the request confirms it.
        Assert.Equal("sid-expired", await Error(await stand.Page(HttpMethod.Post, "/api/sk/save/approve", "session-b", new { sid }), HttpStatusCode.NotFound));
        Assert.Equal("unauthorized", await Error(await stand.Page(HttpMethod.Post, "/api/sk/save/approve", null, new { sid }), HttpStatusCode.Unauthorized));
        Assert.Equal("bad-json", await Error(await stand.Page(HttpMethod.Post, "/api/sk/save/approve", "session-a", new { sid = 5 }), HttpStatusCode.BadRequest));
        Assert.Equal("bad-json", await Error(await stand.Page(HttpMethod.Post, "/api/sk/save/approve", "session-a"), HttpStatusCode.BadRequest));
        var approved = await stand.Page(HttpMethod.Post, "/api/sk/save/approve", "session-a", new { sid });
        Assert.Equal(HttpStatusCode.NoContent, approved.StatusCode);
        AssertNoStore(approved);
        Assert.Equal("approved", (await Status(stand, "", sid)).GetProperty("state").GetString());
        Assert.Equal("in-progress", await Error(await stand.Page(HttpMethod.Post, "/api/sk/save/approve", "session-a", new { sid }), HttpStatusCode.Conflict));

        // The next claim takes the packet; "Cancel" in the app ends the request.
        var (text, _) = await Open(stand, await Envelope_(stand, "", "sk-save-claim", sid, code), "sk-save", sid);
        Assert.Equal("{\"v\":1,\"records\":[" + GiftCardJson + "]}", text);
        Assert.Equal(HttpStatusCode.NoContent, (await Envelope_(stand, "", "sk-save-cancel", sid)).StatusCode);
        Assert.Equal("cancelled", (await Status(stand, "", sid)).GetProperty("state").GetString());
        Assert.Equal(new[] { "challenged", "waiting", "approved", "delivered", "cancelled" }, events.Select(e => e.State));
    }

    [Fact]
    public async Task DeclineOnThePageRefusesTheAppThatWaitsInItsLanguage()
    {
        await using var stand = await StartAsync();
        var sid = (await Json(await stand.Page(HttpMethod.Post, "/api/sk/save/init", "session-a", new { sample = "gift-card" }))).GetProperty("sid").GetString()!;
        var (code, _) = await Open(stand, await Envelope_(stand, "", "sk-save-request", sid), "sk-save-challenge", sid);
        Assert.Equal(HttpStatusCode.Accepted, (await Envelope_(stand, "", "sk-save-claim", sid, code)).StatusCode);

        Assert.Equal("sid-expired", await Error(await stand.Page(HttpMethod.Post, "/api/sk/save/decline", "session-b", new { sid }), HttpStatusCode.NotFound));
        Assert.Equal("unauthorized", await Error(await stand.Page(HttpMethod.Post, "/api/sk/save/decline", null, new { sid }), HttpStatusCode.Unauthorized));
        Assert.Equal(HttpStatusCode.NoContent, (await stand.Page(HttpMethod.Post, "/api/sk/save/decline", "session-a", new { sid })).StatusCode);
        Assert.Equal("declined", (await Status(stand, "", sid)).GetProperty("state").GetString());

        var refused = await Envelope_(stand, "", "sk-save-claim", sid, code, lang: "ru-RU");
        Assert.Equal(HttpStatusCode.Forbidden, refused.StatusCode);
        var body = await Json(refused);
        Assert.Equal(("declined", Messages.Ru.SaveDeclined), (body.GetProperty("error").GetString(), body.GetProperty("message").GetString()));
        Assert.Equal("in-progress", await Error(await stand.Page(HttpMethod.Post, "/api/sk/save/decline", "session-a", new { sid }), HttpStatusCode.Conflict));
    }

    [Fact]
    public async Task WithoutTheOptionTheRoutesAnswerNotConfigured()
    {
        await using var stand = await Stand.StartAsync();
        Assert.Null(stand.Sk.Save);
        foreach (var res in new[]
                 {
                     await stand.Page(HttpMethod.Post, "/api/sk/save/init", "session-a", new { sample = "gift-card" }),
                     await stand.Page(HttpMethod.Get, "/api/sk/save/status?sid=x", "session-a"),
                     await stand.Page(HttpMethod.Post, "/api/sk/save/approve", "session-a", new { sid = "x" }),
                     await stand.Page(HttpMethod.Post, "/api/sk/save/decline", "session-a", new { sid = "x" }),
                     await stand.Post("/sk/save", SkSave.SaveMeta(stand.Site, "sk-save-request", "x")),
                 })
        {
            Assert.Equal("not-configured", await Error(res, HttpStatusCode.NotFound));
            Assert.Equal("saving to the vault is not enabled on this service", (await Json(res)).GetProperty("message").GetString());
        }
        await Assert.ThrowsAsync<InvalidOperationException>(() => stand.Sk.PollSaveAsync("x", "o"));
    }

    [Fact]
    public async Task AServiceThatOpensRequestsFromItsOwnCodeNeedsNoOffer()
    {
        await using var stand = await StartAsync(offer: false);
        // save/init has nothing to ask; the rest of the routes serve the requests the service opened itself.
        Assert.Equal("not-configured", await Error(await stand.Page(HttpMethod.Post, "/api/sk/save/init", "session-a", new { sample = "gift-card" }), HttpStatusCode.NotFound));
        var http = new Microsoft.AspNetCore.Http.DefaultHttpContext();
        http.Request.Headers.UserAgent = "Mozilla/5.0 Firefox/130.0";
        var init = await stand.Sk.InitSaveAsync(http, new[] { GiftCard("demo.example") }, SkDataRequest.OwnerKey("session-a"), stand.Phone.Address);
        var sid = (string)init["sid"]!;
        Assert.Contains("<svg", (string)init["qrSvg"]!);
        var (code, _) = await Open(stand, await Envelope_(stand, "", "sk-save-request", sid), "sk-save-challenge", sid);
        await Open(stand, await Envelope_(stand, "", "sk-save-claim", sid, code), "sk-save", sid);
        Assert.Equal("delivered", (await Status(stand, "", sid)).GetProperty("state").GetString());
    }

    [Fact]
    public async Task PageRoutesNeedASessionAndSomethingToHandOver()
    {
        var log = new CapturedLog();
        await using var stand = await StartAsync(log: log);

        Assert.Equal("unauthorized", await Error(await stand.Page(HttpMethod.Post, "/api/sk/save/init", null, new { sample = "gift-card" }), HttpStatusCode.Unauthorized));
        Assert.Equal("unauthorized", await Error(await stand.Page(HttpMethod.Get, "/api/sk/save/status?sid=x", null), HttpStatusCode.Unauthorized));

        // The page names nothing the service has for it; no body and a body that is not JSON read the same.
        Assert.Equal("nothing-to-save", await Error(await stand.Page(HttpMethod.Post, "/api/sk/save/init", "session-a", new { sample = "passport" }), HttpStatusCode.NotFound));
        Assert.Equal("nothing-to-save", await Error(await stand.Page(HttpMethod.Post, "/api/sk/save/init", "session-a"), HttpStatusCode.NotFound));
        var text = new HttpRequestMessage(HttpMethod.Post, "/api/sk/save/init") { Content = new StringContent("sample=gift-card", Encoding.UTF8, "text/plain") };
        text.Headers.Add("Cookie", "page=session-a");
        Assert.Equal("nothing-to-save", await Error(await stand.Client.SendAsync(text), HttpStatusCode.NotFound));

        // The service's own records do not fit the format: the page gets the code, the developer reads the
        // log, and the log says where and why without the values.
        Assert.DoesNotContain(log.Lines, line => line.Contains("save packet"));
        Assert.Equal("foreign-site", await Error(await stand.Page(HttpMethod.Post, "/api/sk/save/init", "session-a", new { sample = "foreign" }), HttpStatusCode.InternalServerError));
        var line = Assert.Single(log.Lines, l => l.Contains("save packet"));
        Assert.StartsWith("Error: sk-login: save packet refused (foreign-site): records[0]", line);
        Assert.DoesNotContain("p@ss-of-the-test", string.Join('\n', log.Lines));

        // An unknown sid is an expired request.
        Assert.Equal("expired", (await Json(await stand.Page(HttpMethod.Get, "/api/sk/save/status", "session-a"))).GetProperty("state").GetString());
        Assert.Equal("sid-expired", await Error(await stand.Page(HttpMethod.Post, "/api/sk/save/approve", "session-a", new { sid = "no-such-sid" }), HttpStatusCode.NotFound));
    }

    [Fact]
    public async Task TheAppRouteRefusesAnotherProfileInTheRequestLanguageAndLimitsTheBody()
    {
        await using var stand = await StartAsync();
        var stranger = Identity.DeriveIdentityKeys(Identity.GenerateMnemonic());
        var sid = (await Json(await stand.Page(HttpMethod.Post, "/api/sk/save/init", "session-a", new { sample = "gift-card" }, address: stranger.Address))).GetProperty("sid").GetString()!;

        // The request is bound to the profile signed in on the site; this phone is another one.
        var refused = await Envelope_(stand, "", "sk-save-request", sid, lang: "ru");
        Assert.Equal(HttpStatusCode.Forbidden, refused.StatusCode);
        var body = await Json(refused);
        Assert.Equal(("access-denied", Messages.Ru.SaveOtherProfile), (body.GetProperty("error").GetString(), body.GetProperty("message").GetString()));
        Assert.Equal("new", (await Status(stand, "", sid)).GetProperty("state").GetString());

        Assert.Equal("bad-envelope", await Error(await stand.Client.PostAsync("/sk/save", new StringContent("hello", Encoding.UTF8, "text/plain")), HttpStatusCode.BadRequest));
        Assert.Equal("bad-meta", await Error(await stand.Post("/sk/save", SkLogin.LoginMeta(stand.Site, "sk-login", sid)), HttpStatusCode.BadRequest));
        Assert.Equal("sid-expired", await Error(await Envelope_(stand, "", "sk-save-request", "no-such-sid"), HttpStatusCode.NotFound));
        // The app's envelopes carry no data: the limit is the one of sign-in.
        Assert.Equal("bad-envelope", await Error(await stand.Client.PostAsync("/sk/save", new StringContent(new string('a', 20_000), Encoding.UTF8, "text/plain")), HttpStatusCode.RequestEntityTooLarge));
    }
}

// Minimal ASP.NET Core app with Secret Keeper: /sk/login, /sk/request and /sk/save for the
// app, browser routes under /api/sk, a page with the widget at / (sign-in with a
// cookie session, a card form filled from the vault, records handed to the vault and
// asked back), and /me that reads the session.
//
//   SK_SERVER_MNEMONIC="word1 … word12" dotnet run --project examples/AspNetCoreDemo
//
// Without a mnemonic in the environment a random one is generated for the lifetime of the process.
// SK_SITE: the public site of this application, a host or a host with a path
// (example.com/my_application). SK_PATH_BASE=/my_application mounts the application
// below the root of the host, the way an IIS virtual application does.
// SK_TEST_MODE=1: data requests in the test mode, the app sends the values partly masked.
// DEMO_FAKE_PHONE=1 enables POST /demo/phone?sid=…, /demo/phone/data?sid=… and
// /demo/phone/save?sid=…: an emulation of the app to complete a sign-in, a data request
// or a save without a phone (development only).
//
// The page does not poll: OnState of the service feeds a Server-Sent Events stream
// (/api/sk-events) and the widget asks status on its signals.
//
// REDIS_URL=redis://host:port runs the demo as one replica of several: the requests live in
// Redis (Paymastech.SkLogin.Redis), so do the demo sessions, and the signals go through Redis
// pub/sub. Start as many processes as you like on different ports with the same
// SK_SERVER_MNEMONIC; the page may talk to one and the app to another.

using System.Security.Cryptography;
using System.Text.Json;
using System.Threading.Channels;
using Paymastech.SkLogin;
using Paymastech.SkLogin.AspNetCore;
using Paymastech.SkLogin.Crypto;
using Paymastech.SkLogin.Redis;
using StackExchange.Redis;

if (args.Contains("--mnemonic"))
{
    // A new server mnemonic for SK_SERVER_MNEMONIC.
    Console.WriteLine(string.Join(' ', Identity.GenerateMnemonic()));
    return;
}

var builder = WebApplication.CreateBuilder(args);

var mnemonic = Environment.GetEnvironmentVariable("SK_SERVER_MNEMONIC");
var redisUrl = Environment.GetEnvironmentVariable("REDIS_URL");
// Replicas that share a store must share the seed phrase: a random one per process would not do.
if (redisUrl is not null && mnemonic is null)
    throw new InvalidOperationException("REDIS_URL is for several replicas: set SK_SERVER_MNEMONIC, the same for all of them");
var identity = Identity.FromMnemonic(mnemonic ?? string.Join(' ', Identity.GenerateMnemonic()));
var redis = redisUrl is null ? null : await ConnectionMultiplexer.ConnectAsync($"{new Uri(redisUrl).Host}:{new Uri(redisUrl).Port}");
var sessions = new Sessions(redis);
var site = Environment.GetEnvironmentVariable("SK_SITE") ?? "demo.example";
// "A request changed", from the replica the app posted to, to the one holding the page's stream.
var bus = new StateBus(redis);

builder.Services.AddSkLogin<User>(o =>
{
    o.Identity = identity;
    // Several replicas: the requests live in Redis, sealed with a key derived from the seed phrase.
    if (redis is not null) o.Store = new RedisPendingStore<User>(redis.GetDatabase(), identity);
    // A request changed: signal the page. Only the sid goes out.
    o.OnState = change => bus.PublishAsync(change.Sid);
    // SK_SITE: the public site of this application; the QR carries it with the server address and the
    // app posts envelopes to https://<site>/sk/login and https://<site>/sk/request. The demo host is a
    // placeholder: a real phone cannot reach it, use DEMO_FAKE_PHONE=1 or run the demo on a public HTTPS host.
    o.Target = new SkLoginTarget { Site = site };
    // The demo admits everyone: a real service would look up the user by sk1… address, check an allowlist or link to an account here.
    o.Access = address => ValueTask.FromResult(AccessDecision<User>.Granted(new User(address)));
    // The browser learned about admission: issue a cookie session. The return value goes into the JSON (the widget passes it to onSuccess).
    o.OnAuthenticated = async (user, http) =>
    {
        var token = NewToken();
        await sessions.SetAsync(token, user.Address);
        http.Response.Cookies.Append("demo_session", token, new CookieOptions { HttpOnly = true, SameSite = SameSiteMode.Lax, Path = "/" });
        return new { address = user.Address };
    };
    // Data requests (protocol § 4.6): the card form works without sign-in, as a payment page does, so the
    // owner of a request is the page session from the demo_page cookie. Only that browser receives the values.
    o.DataRequest = new SkDataRequestServiceOptions
    {
        Owner = http => ValueTask.FromResult(http.Request.Cookies.TryGetValue(PageCookie, out var token) ? SkDataRequest.OwnerKey(token) : null),
        Store = redis is null ? null : new RedisDataRequestStore(redis.GetDatabase(), identity),
        OnState = change => bus.PublishAsync(change.Sid),
        // What the card is asked for: the app shows these lines on its consent screen. A real service takes
        // them from the order of the session, never from the request body. A record asked back (the
        // service's own type) has no order behind it.
        Items = (_, kind) => ValueTask.FromResult<IReadOnlyList<ContextItem>?>(kind != Kinds.CardDetails ? null : new[]
        {
            new ContextItem("Order", "Demo order No. 1024"),
            new ContextItem("Amount", "100.00 USD"),
        }),
        // A stand: the QR carries mode=test, real records do not come here.
        TestMode = Environment.GetEnvironmentVariable("SK_TEST_MODE") is { Length: > 0 },
    };
    // Saving to the vault (protocol § 4.8, a draft). The owner of a request is the page session, as for
    // the card form.
    o.Save = new SkSaveServiceOptions
    {
        Owner = http => ValueTask.FromResult(http.Request.Cookies.TryGetValue(PageCookie, out var token) ? SkDataRequest.OwnerKey(token) : null),
        // Signed in through Secret Keeper: the records go to that address and to no other, without a
        // question on the page. Not signed in: the page shows the code of the app with "Hand over" and
        // "Decline". The page names a sample, nothing more: a real service takes the values from its own
        // data for the session, never from the page.
        Offer = async (http, payload) =>
        {
            var sample = payload.ValueKind == JsonValueKind.Object && payload.TryGetProperty("sample", out var name) && name.ValueKind == JsonValueKind.String
                ? name.GetString()
                : null;
            var records = SaveSamples.For(sample, site);
            if (records is null) return null;
            var session = http.Request.Cookies["demo_session"];
            return new SaveOffer(records, session is null ? null : await sessions.GetAsync(session));
        },
        Store = redis is null ? null : new RedisSaveStore(redis.GetDatabase(), identity),
        OnState = change => bus.PublishAsync(change.Sid),
    };
});

var app = builder.Build();

// The application below the root of its host: everything, the protocol routes included, moves under the path.
var pathBase = Environment.GetEnvironmentVariable("SK_PATH_BASE");
if (!string.IsNullOrEmpty(pathBase)) app.UsePathBase(pathBase);

// A page session for every browser: a random token in an HttpOnly cookie.
app.Use((http, next) =>
{
    if (!http.Request.Cookies.ContainsKey(PageCookie))
        http.Response.Cookies.Append(PageCookie, NewToken(), new CookieOptions { HttpOnly = true, SameSite = SameSiteMode.Lax, Path = "/" });
    return next(http);
});

app.UseDefaultFiles();
app.UseStaticFiles();
app.UseRouting();
app.MapSkLogin<User>("/api/sk");

app.MapGet("/me", async (HttpContext http) =>
{
    var token = http.Request.Cookies["demo_session"];
    var address = token is null ? null : await sessions.GetAsync(token);
    // host: the page builds the names of the site's own record types from it ("<host>:gift-card").
    return Results.Json(new { user = address is null ? null : new User(address), host = site.Split('/')[0] });
});

app.MapGet("/logout", async (HttpContext http) =>
{
    var token = http.Request.Cookies["demo_session"];
    if (token is not null) await sessions.RemoveAsync(token);
    http.Response.Cookies.Delete("demo_session");
    return Results.Redirect(http.Request.PathBase + "/");
});

// The push channel of the page: one event per change of the request. The event says nothing but "ask
// status": the sid is known only to the page that opened the request, and the outcome is handed over by
// status to that page's session, so the stream needs no session check of its own.
app.MapGet("/api/sk-events", async (string sid, HttpContext http) =>
{
    http.Response.Headers.ContentType = "text/event-stream";
    http.Response.Headers.CacheControl = "no-store";
    http.Response.Headers["X-Accel-Buffering"] = "no";
    await http.Response.WriteAsync(": connected\n\n");
    await http.Response.Body.FlushAsync();
    var signals = Channel.CreateUnbounded<bool>();
    using var listener = bus.Listen(sid, () => signals.Writer.TryWrite(true));
    try
    {
        await foreach (var _ in signals.Reader.ReadAllAsync(http.RequestAborted))
        {
            await http.Response.WriteAsync("data: changed\n\n");
            await http.Response.Body.FlushAsync();
        }
    }
    catch (OperationCanceledException)
    {
        // The page closed the stream.
    }
});

if (Environment.GetEnvironmentVariable("DEMO_FAKE_PHONE") is not null)
{
    // Emulation of the Secret Keeper app: request, challenge parsing, code or cancel.
    var phone = Identity.DeriveIdentityKeys(Identity.GenerateMnemonic());
    app.MapPost("/demo/phone", async (string sid, string? show, string? cancel, SkLoginService<User> sk) =>
    {
        var target = sk.Core.Target;
        string Env(string type, string text = "", int challenge = 1) => Envelope.Encrypt(phone, sk.ServerAddress, text, SkLogin.LoginMeta(target, type, sid, challenge));
        try
        {
            var reply = await sk.HandleEnvelopeAsync(Env("sk-login", challenge: 2), Lang.Ru);
            var armored = ((EnvelopeReply.Challenge)reply).Armored;
            var content = Envelope.Decrypt(phone.X25519Private, armored);
            var challenge = JsonDocument.Parse(content.Text).RootElement;
            var code = challenge.GetProperty("code").GetString()!;
            var items = challenge.GetProperty("items").Clone();
            if (cancel is not null)
            {
                await sk.HandleEnvelopeAsync(Env("sk-login-cancel"), Lang.Ru);
                return Results.Json(new { cancelled = true, items });
            }
            if (show is not null) return Results.Json(new { code, items });
            await sk.HandleEnvelopeAsync(Env("sk-login-code", code), Lang.Ru);
            return Results.Json(new { sent = true, items, address = phone.Address });
        }
        catch (LoginException e)
        {
            return Results.Json(new { error = e.Code, message = e.Message }, statusCode: e.Status);
        }
    });

    // The same for a data request: the app asks, reads the code from the challenge and sends a sample
    // card. It sends the CVV too, as older app builds did: the server drops it. With kind=<host>:gift-card
    // (and fields=code for a part of it) the phone answers the way the app answers a request for a record
    // the site gave: a packet with that one record, as if the site had saved it before.
    app.MapPost("/demo/phone/data", async (string sid, string? cancel, string? kind, string? fields, SkLoginService<User> sk) =>
    {
        var target = sk.Core.Target;
        kind ??= Kinds.CardDetails;
        var own = Kinds.IsOwnType(kind);
        var set = own ? Kinds.RequestSet(kind, fields?.Split(',')) : Kinds.All[Kinds.CardDetails];
        if (set is null || (!own && kind != Kinds.CardDetails))
            return Results.Json(new { error = "bad-kind", message = "the phone of the demo knows card-details and the site's own types" }, statusCode: 400);
        // In the test mode the app masks the values and marks both of its envelopes; a record of the
        // site's own type is never masked.
        var masked = !own && sk.Request!.TestMode;
        string Env(string type, string text = "", string? code = null, int challenge = 1) =>
            Envelope.Encrypt(phone, sk.ServerAddress, text, SkDataRequest.RequestMeta(target, type, sid, kind, set, code, challenge, masked));
        try
        {
            var reply = await sk.HandleDataEnvelopeAsync(Env("sk-data-request", challenge: 2), Lang.En);
            var content = Envelope.Decrypt(phone.X25519Private, ((DataReply.Challenge)reply).Armored);
            var challenge = JsonDocument.Parse(content.Text).RootElement;
            var code = challenge.GetProperty("code").GetString()!;
            var items = challenge.GetProperty("items").Clone();
            if (cancel is not null)
            {
                var meta = JsonSerializer.Serialize(new { type = "sk-data-cancel", data = new { target, v = SkLogin.Version, sid } });
                await sk.HandleDataEnvelopeAsync(Envelope.Encrypt(phone, sk.ServerAddress, string.Empty, meta), Lang.En);
                return Results.Json(new { cancelled = true, items });
            }
            if (own)
            {
                // The sample gift card under the asked type, only the fields of the request set.
                var given = SaveSamples.For("gift-card", target)![0];
                var record = new SaveRecord
                {
                    Type = kind,
                    TypeName = given.TypeName,
                    Title = given.Title,
                    Description = given.Description,
                    Fields = given.Fields.Where(field => set.Count == 0 || (field.Key is not null && set.Contains(field.Key))).ToArray(),
                };
                await sk.HandleDataEnvelopeAsync(Env("sk-data", SavePacket.Text(new[] { record }, target), code), Lang.En);
                return Results.Json(new { sent = true, items, address = phone.Address });
            }
            var card = masked
                ? new { holder = "IV** ****OV", pan = "41** **** **** **11", exp = "1*/*9", cvv = "***" }
                : new { holder = "IVAN IVANOV", pan = "4111 1111 1111 1111", exp = "12/29", cvv = "123" };
            await sk.HandleDataEnvelopeAsync(Env("sk-data", JsonSerializer.Serialize(card), code), Lang.En);
            return Results.Json(new { sent = true, items, address = phone.Address });
        }
        catch (LoginException e)
        {
            return Results.Json(new { error = e.Code, message = e.Message }, statusCode: e.Status);
        }
        catch (SavePacketException e)
        {
            // A type of another host: this site cannot have given such a record.
            return Results.Json(new { error = e.Code, message = e.Message }, statusCode: 400);
        }
    });

    // Saving to the vault: the app asks, reads the code from the challenge and claims the records. While
    // the page shows the code and waits for "Hand over" the app repeats the same claim, here each second
    // for a minute at most. cancel=1 declines in the app after the records arrived. The reply names the
    // records, never their values.
    app.MapPost("/demo/phone/save", async (string sid, string? cancel, SkLoginService<User> sk, CancellationToken ct) =>
    {
        if (sk.Save is not { } save) return Results.Json(new { error = "not-configured" }, statusCode: 404);
        string Env(string type, string? code = null, int challenge = 1, int? saved = null) =>
            Envelope.Encrypt(phone, sk.ServerAddress, string.Empty, SkSave.SaveMeta(save.Target, type, sid, code, challenge, saved));
        try
        {
            var first = await save.HandleEnvelopeAsync(Env("sk-save-request", challenge: 2), Lang.En, ct);
            var challenge = Envelope.Decrypt(phone.X25519Private, ((SaveReply.Challenge)first).Armored);
            var code = JsonDocument.Parse(challenge.Text).RootElement.GetProperty("code").GetString()!;
            var reply = await save.HandleEnvelopeAsync(Env("sk-save-claim", code), Lang.En, ct);
            var waited = reply is SaveReply.Waiting;
            if (waited) Console.WriteLine($"fake phone: the code is {code}, press \"Hand over\" on the page");
            for (var i = 0; reply is SaveReply.Waiting && i < 60; i++)
            {
                await Task.Delay(1000, ct);
                reply = await save.HandleEnvelopeAsync(Env("sk-save-claim", code), Lang.En, ct);
            }
            if (reply is not SaveReply.Packet packet) return Results.Json(new { error = "timeout", message = "nobody pressed \"Hand over\" on the page" }, statusCode: 408);
            var records = JsonDocument.Parse(Envelope.Decrypt(phone.X25519Private, packet.Armored).Text).RootElement.GetProperty("records")
                .EnumerateArray()
                .Select(r => new
                {
                    type = r.GetProperty("type").GetString(),
                    typeName = r.GetProperty("typeName").GetString(),
                    title = r.TryGetProperty("title", out var title) ? title.GetString() : null,
                    fields = r.GetProperty("fields").GetArrayLength(),
                })
                .ToList();
            if (cancel is not null)
            {
                await save.HandleEnvelopeAsync(Env("sk-save-cancel"), Lang.En, ct);
                return Results.Json(new { cancelled = true, code, waited, records });
            }
            await save.HandleEnvelopeAsync(Env("sk-save-done", saved: records.Count), Lang.En, ct);
            return Results.Json(new { saved = records.Count, code, waited, records, address = phone.Address });
        }
        catch (LoginException e)
        {
            return Results.Json(new { error = e.Code, message = e.Message }, statusCode: e.Status);
        }
    });
}

app.Lifetime.ApplicationStarted.Register(() =>
    Console.WriteLine($"demo: {app.Urls.FirstOrDefault() ?? "http://localhost:5000"}{pathBase}/  site: {app.Services.GetRequiredService<SkLoginService<User>>().Core.Target}  target: {pathBase}/api/sk/target"));
app.Run();

static string NewToken() => Convert.ToBase64String(RandomNumberGenerator.GetBytes(24)).TrimEnd('=').Replace('+', '-').Replace('/', '_');

record User(string Address);

partial class Program
{
    private const string PageCookie = "demo_page";
}

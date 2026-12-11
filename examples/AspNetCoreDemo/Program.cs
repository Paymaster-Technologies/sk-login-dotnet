// Minimal ASP.NET Core app with Secret Keeper: /sk/login and /sk/request for the
// app, browser routes under /api/sk, a page with the widget at / (sign-in with a
// cookie session and a card form filled from the vault), and /me that reads the session.
//
//   SK_SERVER_MNEMONIC="word1 … word12" dotnet run --project examples/AspNetCoreDemo
//
// Without a mnemonic in the environment a random one is generated for the lifetime of the process.
// SK_SITE: the public site of this application, a host or a host with a path
// (example.com/my_application). SK_PATH_BASE=/my_application mounts the application
// below the root of the host, the way an IIS virtual application does.
// SK_TEST_MODE=1: data requests in the test mode, the app sends the values partly masked.
// DEMO_FAKE_PHONE=1 enables POST /demo/phone?sid=… and /demo/phone/data?sid=…: an
// emulation of the app to complete a sign-in or a data request without a phone
// (development only).

using System.Collections.Concurrent;
using System.Security.Cryptography;
using System.Text.Json;
using Paymastech.SkLogin;
using Paymastech.SkLogin.AspNetCore;
using Paymastech.SkLogin.Crypto;

if (args.Contains("--mnemonic"))
{
    // A new server mnemonic for SK_SERVER_MNEMONIC.
    Console.WriteLine(string.Join(' ', Identity.GenerateMnemonic()));
    return;
}

var builder = WebApplication.CreateBuilder(args);

var mnemonic = Environment.GetEnvironmentVariable("SK_SERVER_MNEMONIC") ?? string.Join(' ', Identity.GenerateMnemonic());
var sessions = new ConcurrentDictionary<string, User>();

builder.Services.AddSkLogin<User>(o =>
{
    o.Mnemonic = mnemonic;
    // SK_SITE: the public site of this application; the QR carries it with the server address and the
    // app posts envelopes to https://<site>/sk/login and https://<site>/sk/request. The demo host is a
    // placeholder: a real phone cannot reach it, use DEMO_FAKE_PHONE=1 or run the demo on a public HTTPS host.
    o.Target = new SkLoginTarget { Site = Environment.GetEnvironmentVariable("SK_SITE") ?? "demo.example" };
    // The demo admits everyone: a real service would look up the user by sk1… address, check an allowlist or link to an account here.
    o.Access = address => ValueTask.FromResult(AccessDecision<User>.Granted(new User(address)));
    // The browser learned about admission: issue a cookie session. The return value goes into the JSON (the widget passes it to onSuccess).
    o.OnAuthenticated = (user, http) =>
    {
        var token = NewToken();
        sessions[token] = user;
        http.Response.Cookies.Append("demo_session", token, new CookieOptions { HttpOnly = true, SameSite = SameSiteMode.Lax, Path = "/" });
        return ValueTask.FromResult<object?>(new { address = user.Address });
    };
    // Data requests (protocol § 4.6): the card form works without sign-in, as a payment page does, so the
    // owner of a request is the page session from the demo_page cookie. Only that browser receives the values.
    o.DataRequest = new SkDataRequestServiceOptions
    {
        Owner = http => ValueTask.FromResult(http.Request.Cookies.TryGetValue(PageCookie, out var token) ? SkDataRequest.OwnerKey(token) : null),
        // What the card is asked for: the app shows these lines on its consent screen. A real service takes
        // them from the order of the session, never from the request body.
        Items = (_, _) => ValueTask.FromResult<IReadOnlyList<ContextItem>?>(new[]
        {
            new ContextItem("Order", "Demo order No. 1024"),
            new ContextItem("Amount", "100.00 USD"),
        }),
        // A stand: the QR carries mode=test, real records do not come here.
        TestMode = Environment.GetEnvironmentVariable("SK_TEST_MODE") is { Length: > 0 },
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

app.MapGet("/me", (HttpContext http) =>
{
    var token = http.Request.Cookies["demo_session"];
    var user = token is not null && sessions.TryGetValue(token, out var u) ? u : null;
    return Results.Json(new { user });
});

app.MapGet("/logout", (HttpContext http) =>
{
    var token = http.Request.Cookies["demo_session"];
    if (token is not null) sessions.TryRemove(token, out _);
    http.Response.Cookies.Delete("demo_session");
    return Results.Redirect(http.Request.PathBase + "/");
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
    // card. It sends the CVV too, as older app builds did: the server drops it.
    app.MapPost("/demo/phone/data", async (string sid, string? cancel, SkLoginService<User> sk) =>
    {
        var target = sk.Core.Target;
        var fields = Kinds.All[Kinds.CardDetails];
        // In the test mode the app masks the values and marks both of its envelopes.
        var masked = sk.Request!.TestMode;
        string Env(string type, string text = "", string? code = null, int challenge = 1) =>
            Envelope.Encrypt(phone, sk.ServerAddress, text, SkDataRequest.RequestMeta(target, type, sid, Kinds.CardDetails, fields, code, challenge, masked));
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

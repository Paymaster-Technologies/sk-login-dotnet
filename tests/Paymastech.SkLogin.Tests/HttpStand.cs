using System.Net.Http.Json;
using System.Text;
using Microsoft.AspNetCore.Builder;
using Microsoft.AspNetCore.Hosting;
using Microsoft.AspNetCore.TestHost;
using Microsoft.Extensions.DependencyInjection;
using Microsoft.Extensions.Hosting;
using Paymastech.SkLogin.AspNetCore;
using Paymastech.SkLogin.Crypto;

namespace Paymastech.SkLogin.Tests;

internal sealed record PageUser(string Address);

/// <summary>A running application: Site as given, optionally under a path base, with or without data requests;
/// <c>configure</c> sets the rest of the options (saving to the vault), <c>services</c> adds to the container.
/// The page session is the "page" cookie.</summary>
internal sealed class Stand : IAsyncDisposable
{
    public required IHost Host { get; init; }
    public required HttpClient Client { get; init; }
    public required SkLoginService<PageUser> Sk { get; init; }
    public required string Site { get; init; }
    public IdentityKeys Phone { get; } = Identity.DeriveIdentityKeys(Identity.GenerateMnemonic());

    public static async Task<Stand> StartAsync(string site = "demo.example", string? pathBase = null, bool dataRequest = true, bool testMode = false, Action<SkLoginServiceOptions<PageUser>>? configure = null, Action<IServiceCollection>? services = null)
    {
        var host = await new HostBuilder()
            .ConfigureWebHost(web => web.UseTestServer().ConfigureServices(container =>
            {
                container.AddRouting();
                services?.Invoke(container);
                container.AddSkLogin<PageUser>(o =>
                {
                    o.Mnemonic = string.Join(' ', Identity.GenerateMnemonic());
                    o.Target = new SkLoginTarget { Site = site };
                    o.Access = address => ValueTask.FromResult(AccessDecision<PageUser>.Granted(new PageUser(address)));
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
                app.UseEndpoints(e => e.MapSkLogin<PageUser>("/api/sk"));
            }))
            .StartAsync();
        return new Stand
        {
            Host = host,
            Client = host.GetTestClient(),
            Sk = host.Services.GetRequiredService<SkLoginService<PageUser>>(),
            Site = host.Services.GetRequiredService<SkLoginService<PageUser>>().Core.Target,
        };
    }

    public async ValueTask DisposeAsync()
    {
        Client.Dispose();
        await Host.StopAsync();
        Host.Dispose();
    }

    /// <summary>A request from the page: <paramref name="session"/> is its cookie, null is a page without a session;
    /// <paramref name="address"/> is the Secret Keeper address the person signed in with (the "address" cookie).</summary>
    public Task<HttpResponseMessage> Page(HttpMethod method, string path, string? session, object? json = null, string? forwardedFor = null, string? address = null)
    {
        var req = new HttpRequestMessage(method, path);
        var cookies = new[] { session is null ? null : $"page={session}", address is null ? null : $"address={address}" }.Where(c => c is not null).ToList();
        if (cookies.Count > 0) req.Headers.Add("Cookie", string.Join("; ", cookies));
        if (forwardedFor is not null) req.Headers.Add("X-Forwarded-For", forwardedFor);
        if (json is not null) req.Content = JsonContent.Create(json);
        return Client.SendAsync(req);
    }

    /// <summary>What the app does: POST the envelope to https://&lt;site&gt;/sk/request (or /sk/login, /sk/save); <paramref name="path"/> is the path part of that URL.</summary>
    public Task<HttpResponseMessage> Post(string path, string meta, string text = "", string? acceptLanguage = null)
    {
        var req = new HttpRequestMessage(HttpMethod.Post, path)
        {
            Content = new StringContent(Envelope.Encrypt(Phone, Sk.ServerAddress, text, meta), Encoding.UTF8, "text/plain"),
        };
        if (acceptLanguage is not null) req.Headers.AcceptLanguage.ParseAdd(acceptLanguage);
        return Client.SendAsync(req);
    }

    /// <summary>meta as the app writes it: the set it declares is the whole dictionary, for the service's own
    /// type the whole record (an empty list).</summary>
    public string Meta(string type, string sid, string kind, string? code = null, int challenge = 1, bool masked = false) =>
        SkDataRequest.RequestMeta(Site, type, sid, kind, Kinds.IsKind(kind) ? Kinds.All[kind] : Array.Empty<string>(), code, challenge, masked);
}

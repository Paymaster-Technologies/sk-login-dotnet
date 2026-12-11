using System.Text;
using System.Text.Json;
using Microsoft.AspNetCore.Builder;
using Microsoft.AspNetCore.Http;
using Microsoft.AspNetCore.Routing;
using Microsoft.Extensions.DependencyInjection;

namespace Paymastech.SkLogin.AspNetCore;

public static class SkLoginServiceCollectionExtensions
{
    /// <summary>Registers <see cref="SkLoginService{TUser}"/> (singleton). Options are read once, on first access.</summary>
    public static IServiceCollection AddSkLogin<TUser>(this IServiceCollection services, Action<SkLoginServiceOptions<TUser>> configure)
    {
        services.AddSingleton(sp =>
        {
            var options = new SkLoginServiceOptions<TUser>();
            configure(options);
            return new SkLoginService<TUser>(options);
        });
        return services;
    }

    /// <summary>Same, but with access to the container (configuration, user repository).</summary>
    public static IServiceCollection AddSkLogin<TUser>(this IServiceCollection services, Action<IServiceProvider, SkLoginServiceOptions<TUser>> configure)
    {
        services.AddSingleton(sp =>
        {
            var options = new SkLoginServiceOptions<TUser>();
            configure(sp, options);
            return new SkLoginService<TUser>(options);
        });
        return services;
    }
}

public static class SkLoginEndpointRouteBuilderExtensions
{
    public const string DefaultPrefix = "/api/sk";

    private static readonly JsonSerializerOptions Json = new(JsonSerializerDefaults.Web)
    {
        Encoder = System.Text.Encodings.Web.JavaScriptEncoder.UnsafeRelaxedJsonEscaping,
    };

    /// <summary>
    /// The Secret Keeper routes. For the app: POST /sk/login and POST /sk/request (text/plain envelopes; the
    /// app builds these URLs from the site in the QR, so they are mapped at the root of the application
    /// regardless of <paramref name="prefix"/>; an application below the root of its host, with a path
    /// in SkLoginTarget.Site, gets them under that path from its path base). For the browser, under
    /// <paramref name="prefix"/>: POST init, GET status?sid=, POST code {sid, code}, GET target, and for data
    /// requests POST request/init {kind, fields?} and GET request/status?sid= (404 not-configured without
    /// the DataRequest option); POST login there is an alias of /sk/login for older app builds that know
    /// the service by an embedded id (see SkLoginTarget.LegacyTargets). Every response but GET target is no-store.
    /// The returned group holds the prefixed routes only.
    /// </summary>
    public static RouteGroupBuilder MapSkLogin<TUser>(this IEndpointRouteBuilder endpoints, string prefix = DefaultPrefix)
    {
        var group = endpoints.MapGroup(prefix.TrimEnd('/'));

        endpoints.MapPost(SkLogin.LoginPath, LoginAsync<TUser>).AddEndpointFilter(NoStore);
        group.MapPost("/login", LoginAsync<TUser>).AddEndpointFilter(NoStore);

        endpoints.MapPost(SkLogin.RequestPath, DataAsync<TUser>).AddEndpointFilter(NoStore);

        group.MapPost("/request/init", async (HttpContext http, SkLoginService<TUser> sk, CancellationToken ct) =>
        {
            if (sk.Options.DataRequest is null) return NotConfigured();
            var owner = await sk.Options.DataRequest.Owner(http);
            if (owner is null) return Unauthorized();
            var payload = await ReadJsonObjectAsync(http.Request, sk.Options.MaxBodyBytes, ct);
            var kind = StringOf(payload, "kind");
            if (!Kinds.IsKind(kind)) return Error(400, "bad-kind", "kind must be one of: " + string.Join(", ", Kinds.Ids));
            // The page may narrow the request to some keys of the kind dictionary, nothing else;
            // no list or an empty one asks for the whole dictionary.
            IReadOnlyList<string>? fields = null;
            if (payload.ValueKind == JsonValueKind.Object && payload.TryGetProperty("fields", out var asked))
            {
                fields = Kinds.RequestFields(kind!, asked);
                if (fields is null) return Error(400, "bad-fields", $"fields must be a list of keys of the {kind} dictionary: " + string.Join(", ", Kinds.All[kind!]));
                if (asked.GetArrayLength() == 0) fields = null;
            }
            var items = sk.Options.DataRequest.Items is { } describe ? await describe(http, kind!) : null;
            return Results.Json(await sk.InitRequestAsync(http, kind!, owner, fields, items, ct), Json);
        }).AddEndpointFilter(NoStore);

        group.MapGet("/request/status", async (HttpContext http, SkLoginService<TUser> sk, string? sid, CancellationToken ct) =>
        {
            if (sk.Options.DataRequest is null) return NotConfigured();
            var owner = await sk.Options.DataRequest.Owner(http);
            if (owner is null) return Unauthorized();
            var poll = await sk.PollRequestAsync(sid ?? string.Empty, owner, ct);
            var body = new Dictionary<string, object?> { ["state"] = poll.State };
            if (poll.ExpiresInMs is not null) body["expiresInMs"] = poll.ExpiresInMs;
            if (poll.Values is not null)
            {
                body["values"] = poll.Values;
                body["sender"] = poll.Sender;
                body["filledAt"] = poll.FilledAt;
                if (poll.Masked) body["masked"] = true;
            }
            return Results.Json(body, Json);
        }).AddEndpointFilter(NoStore);

        group.MapPost("/init", async (HttpContext http, SkLoginService<TUser> sk, CancellationToken ct) =>
            Results.Json(await sk.InitAsync(http, ct), Json)).AddEndpointFilter(NoStore);

        group.MapGet("/status", async (HttpContext http, SkLoginService<TUser> sk, string? sid, CancellationToken ct) =>
        {
            if (string.IsNullOrEmpty(sid)) return Error(400, "bad-request", "sid is required");
            var result = await sk.PollAsync(sid, ct);
            var body = new Dictionary<string, object?> { ["state"] = result.State };
            if (result.Reason is not null) body["reason"] = result.Reason;
            if (result.State == "authenticated" && sk.Options.OnAuthenticated is not null)
                Merge(body, await sk.Options.OnAuthenticated(result.User!, http));
            return Results.Json(body, Json);
        }).AddEndpointFilter(NoStore);

        group.MapPost("/code", async (HttpContext http, SkLoginService<TUser> sk, CancellationToken ct) =>
        {
            var payload = await ReadJsonObjectAsync(http.Request, sk.Options.MaxBodyBytes, ct);
            var (sid, code) = (StringOf(payload, "sid"), StringOf(payload, "code"));
            if (string.IsNullOrEmpty(sid) || string.IsNullOrEmpty(code)) return Error(400, "bad-request", "sid and code are required");
            var lang = Messages.LangFromAcceptLanguage(http.Request.Headers.AcceptLanguage.ToString());
            try
            {
                var user = await sk.SubmitCodeAsync(sid, code, lang, ct);
                var body = new Dictionary<string, object?> { ["ok"] = true };
                if (sk.Options.OnAuthenticated is not null) Merge(body, await sk.Options.OnAuthenticated(user, http));
                return Results.Json(body, Json);
            }
            catch (LoginException e) when (e.Code == RefusalCode.AccessDenied)
            {
                return Results.Json(new { denied = true, reason = e.Reason, message = e.Message }, Json, statusCode: 403);
            }
            catch (LoginException e)
            {
                return Error(e.Status, e.Code, e.Message);
            }
        }).AddEndpointFilter(NoStore);

        group.MapGet("/target", (HttpContext http, SkLoginService<TUser> sk) =>
        {
            // A site's endpoints follow from the site itself: that is where the app posts, whatever
            // host answers this request. An embedded id has its URLs built into the app; show ours.
            var root = sk.Core.Site is { } site ? $"https://{site}" : sk.Options.Target!.PublicUrl?.TrimEnd('/') ?? OriginOf(http.Request);
            var t = sk.Target($"{root}{SkLogin.LoginPath}", $"{root}{SkLogin.RequestPath}");
            var body = new Dictionary<string, object?> { ["id"] = t.Id };
            if (t.Site is not null) body["site"] = t.Site;
            body["v"] = t.V;
            body["url"] = t.Url;
            if (t.RequestUrl is not null) body["requestUrl"] = t.RequestUrl;
            body["serverAddress"] = t.ServerAddress;
            body["checkDigits"] = t.CheckDigits;
            return Results.Json(body, Json);
        });

        return group;
    }

    /// <summary>An envelope from the app: challenge as text/plain, {sent: true} for a code, 204 for a cancel.</summary>
    private static async Task<IResult> LoginAsync<TUser>(HttpContext http, SkLoginService<TUser> sk, CancellationToken ct)
    {
        var body = await ReadBodyAsync(http.Request, sk.Options.MaxBodyBytes, ct);
        if (body is null) return Error(413, "bad-envelope", "envelope is too large");
        var lang = Messages.LangFromAcceptLanguage(http.Request.Headers.AcceptLanguage.ToString());
        try
        {
            var reply = await sk.HandleEnvelopeAsync(body, lang, ct);
            return reply switch
            {
                EnvelopeReply.Challenge c => Results.Text(c.Armored, "text/plain", Encoding.UTF8),
                EnvelopeReply.CodeAccepted => Results.Json(new { sent = true }, Json),
                _ => Results.NoContent(),
            };
        }
        catch (LoginException e)
        {
            return Error(e.Status, e.Code, e.Message);
        }
    }

    /// <summary>A data request envelope from the app: challenge as text/plain; 204 once the values are
    /// taken (they wait for the page, nothing for the app) and for a cancel.</summary>
    private static async Task<IResult> DataAsync<TUser>(HttpContext http, SkLoginService<TUser> sk, CancellationToken ct)
    {
        if (sk.Options.DataRequest is null) return NotConfigured();
        var body = await ReadBodyAsync(http.Request, sk.Options.DataRequest.MaxBodyBytes, ct);
        if (body is null) return Error(413, "bad-envelope", "envelope is too large");
        var lang = Messages.LangFromAcceptLanguage(http.Request.Headers.AcceptLanguage.ToString());
        try
        {
            return await sk.HandleDataEnvelopeAsync(body, lang, ct) is DataReply.Challenge c
                ? Results.Text(c.Armored, "text/plain", Encoding.UTF8)
                : Results.NoContent();
        }
        catch (LoginException e)
        {
            return Error(e.Status, e.Code, e.Message);
        }
    }

    private static IResult NotConfigured() => Error(404, "not-configured", "data requests are not enabled on this service");

    private static IResult Unauthorized() => Error(401, "unauthorized", "no page session");

    /// <summary>Nothing these routes return may be kept by a cache: one-time ids, codes, sessions, vault values.</summary>
    private static ValueTask<object?> NoStore(EndpointFilterInvocationContext context, EndpointFilterDelegate next)
    {
        context.HttpContext.Response.Headers.CacheControl = "no-store";
        return next(context);
    }

    /// <summary>The JSON object a page posted; anything else (no body, not JSON, too large) reads as no object.</summary>
    private static async Task<JsonElement> ReadJsonObjectAsync(HttpRequest req, int maxBytes, CancellationToken ct)
    {
        var body = await ReadBodyAsync(req, maxBytes, ct);
        if (string.IsNullOrWhiteSpace(body)) return default;
        try
        {
            using var doc = JsonDocument.Parse(body);
            return doc.RootElement.ValueKind == JsonValueKind.Object ? doc.RootElement.Clone() : default;
        }
        catch (JsonException)
        {
            return default;
        }
    }

    private static string? StringOf(JsonElement payload, string name) =>
        payload.ValueKind == JsonValueKind.Object && payload.TryGetProperty(name, out var value) && value.ValueKind == JsonValueKind.String ? value.GetString() : null;

    private static IResult Error(int status, string code, string message) =>
        Results.Json(new { error = code, message }, Json, statusCode: status);

    /// <summary>Public origin behind a proxy: X-Forwarded-Proto and X-Forwarded-Host, otherwise from the request;
    /// with the path base when the application lives below the root of the host.</summary>
    private static string OriginOf(HttpRequest req)
    {
        var proto = req.Headers["x-forwarded-proto"].ToString().Split(',')[0].Trim();
        var host = req.Headers["x-forwarded-host"].ToString().Split(',')[0].Trim();
        if (proto.Length == 0) proto = req.Scheme;
        if (host.Length == 0) host = req.Host.Value;
        return $"{proto}://{host}{req.PathBase}";
    }

    /// <summary>Body as text with a limit; null if it exceeds the limit.</summary>
    private static async Task<string?> ReadBodyAsync(HttpRequest req, int maxBytes, CancellationToken ct)
    {
        using var ms = new MemoryStream();
        var buffer = new byte[8192];
        int read;
        while ((read = await req.Body.ReadAsync(buffer, ct)) > 0)
        {
            if (ms.Length + read > maxBytes) return null;
            ms.Write(buffer, 0, read);
        }
        return Encoding.UTF8.GetString(ms.ToArray());
    }

    /// <summary>Fields from the OnAuthenticated return value merged over the response (anonymous type, record, dictionary).</summary>
    private static void Merge(Dictionary<string, object?> body, object? extra)
    {
        if (extra is null) return;
        using var doc = JsonDocument.Parse(JsonSerializer.Serialize(extra, extra.GetType(), Json));
        if (doc.RootElement.ValueKind != JsonValueKind.Object) return;
        foreach (var p in doc.RootElement.EnumerateObject()) body[p.Name] = p.Value.Clone();
    }
}

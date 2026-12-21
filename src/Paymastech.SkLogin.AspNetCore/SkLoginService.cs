using Microsoft.AspNetCore.Http;
using Paymastech.SkLogin.Crypto;
using QRCoder;

namespace Paymastech.SkLogin.AspNetCore;

/// <summary>What GET target returns: a public description of the service. The protocol does not need it
/// (the app takes the host and the server address from the QR); it is for people and tooling.</summary>
/// <param name="Id">Service id: the site or the embedded target id; what meta.data.target carries.</param>
/// <param name="Site">The site (host, with its path if any) when configured with Site, otherwise null (omitted from JSON).</param>
/// <param name="V">Protocol version.</param>
/// <param name="Url">Login endpoint URL the app posts envelopes to.</param>
/// <param name="ServerAddress">sk1… address of the server identity.</param>
/// <param name="CheckDigits">Check digits of the address for visual comparison.</param>
/// <param name="RequestUrl">Data request endpoint URL, when data requests are configured (otherwise omitted from JSON).</param>
public sealed record TargetInfo(string Id, string? Site, int V, string Url, string ServerAddress, string CheckDigits, string? RequestUrl = null);

/// <summary>
/// Core wrapper for ASP.NET Core: request context from HttpContext, QR for the
/// widget, target description. Registered by AddSkLogin, used by the MapSkLogin
/// endpoints; also available to your own controllers.
/// </summary>
public sealed class SkLoginService<TUser>
{
    public SkLoginServiceOptions<TUser> Options { get; }
    public SkLogin<TUser> Core { get; }
    /// <summary>Data requests (protocol § 4.6); null without the DataRequest option.</summary>
    public SkDataRequest? Request { get; }
    /// <summary>Saving to the vault (protocol § 4.8); null without the Save option.</summary>
    public SkSave? Save { get; }
    public string ServerAddress => Core.ServerAddress;

    public SkLoginService(SkLoginServiceOptions<TUser> options)
    {
        Options = options;
        var core = options.ToCore();
        Core = new SkLogin<TUser>(core);
        Request = options.ToDataRequest(core.Identity);
        Save = options.ToSave(core.Identity);
    }

    /// <summary>The browser behind the request: for the context lines of challenge v2.</summary>
    private RequestContext ContextOf(HttpContext http) => Context.FromHeaders(
        name => http.Request.Headers.TryGetValue(name, out var v) ? v.ToString() : null,
        http.Connection.RemoteIpAddress?.ToString(),
        Options.TrustProxy,
        Options.TrustedProxies);

    /// <summary>Step 1 for the browser: sid, links and (by default) the QR as SVG.</summary>
    public async Task<Dictionary<string, object?>> InitAsync(HttpContext http, CancellationToken ct = default)
    {
        var init = await Core.InitAsync(ContextOf(http), ct);
        var result = new Dictionary<string, object?>
        {
            ["sid"] = init.Sid,
            ["payloadUrl"] = init.PayloadUrl,
            ["schemeUrl"] = init.SchemeUrl,
            ["expiresAt"] = init.ExpiresAt,
            ["ttlMs"] = init.TtlMs,
            ["expiresInMs"] = init.ExpiresInMs,
        };
        if (Options.Qr) result["qrSvg"] = QrSvg(init.PayloadUrl);
        return result;
    }

    public Task<EnvelopeReply> HandleEnvelopeAsync(string body, Lang lang, CancellationToken ct = default) => Core.HandleEnvelopeAsync(body, lang, ct);
    public Task<TUser> SubmitCodeAsync(string sid, string code, Lang lang, CancellationToken ct = default) => Core.SubmitCodeAsync(sid, code, lang, ct);
    public Task<PollResult<TUser>> PollAsync(string sid, CancellationToken ct = default) => Core.PollAsync(sid, ct);

    /// <summary>A data request for a record of <paramref name="kind"/> from the page session <paramref name="owner"/>:
    /// sid, the request set, links and (by default) the QR as SVG. <paramref name="fields"/> narrows the request
    /// to some keys of the kind dictionary, <paramref name="items"/> are the service's lines about the request
    /// for the app's consent screen.</summary>
    /// <exception cref="InvalidOperationException">data requests are not configured</exception>
    /// <exception cref="ArgumentException">unknown kind, or a key outside its dictionary</exception>
    public async Task<Dictionary<string, object?>> InitRequestAsync(HttpContext http, string kind, string owner, IEnumerable<string>? fields = null, IEnumerable<ContextItem>? items = null, CancellationToken ct = default)
    {
        var init = await DataRequest().InitAsync(kind, owner, ContextOf(http), fields, items, ct);
        var result = new Dictionary<string, object?>
        {
            ["sid"] = init.Sid,
            ["kind"] = init.Kind,
            ["fields"] = init.Fields,
            ["payloadUrl"] = init.PayloadUrl,
            ["schemeUrl"] = init.SchemeUrl,
            ["expiresAt"] = init.ExpiresAt,
            ["ttlMs"] = init.TtlMs,
            ["expiresInMs"] = init.ExpiresInMs,
        };
        if (Options.Qr) result["qrSvg"] = QrSvg(init.PayloadUrl);
        return result;
    }

    public Task<DataReply> HandleDataEnvelopeAsync(string body, Lang lang, CancellationToken ct = default) => DataRequest().HandleEnvelopeAsync(body, lang, ct);
    public Task<DataRequestPoll> PollRequestAsync(string sid, string owner, CancellationToken ct = default) => DataRequest().PollAsync(sid, owner, ct);

    /// <summary>A save request plus (by default) the QR as SVG: <paramref name="records"/> go to the person of
    /// the page session <paramref name="owner"/>; <paramref name="address"/> binds the request to the profile
    /// the person signed in with, <paramref name="items"/> are the service's lines about the request for the
    /// app's screen.</summary>
    /// <exception cref="InvalidOperationException">saving is not configured</exception>
    /// <exception cref="SavePacketException">the app would refuse the records</exception>
    public async Task<Dictionary<string, object?>> InitSaveAsync(HttpContext http, IEnumerable<SaveRecord> records, string owner, string? address = null, IEnumerable<ContextItem>? items = null, CancellationToken ct = default)
    {
        var init = await Saving().InitAsync(records, owner, ContextOf(http), address, items, ct);
        var result = new Dictionary<string, object?>
        {
            ["sid"] = init.Sid,
            ["count"] = init.Count,
            ["bound"] = init.Bound,
            ["payloadUrl"] = init.PayloadUrl,
            ["schemeUrl"] = init.SchemeUrl,
            ["expiresAt"] = init.ExpiresAt,
            ["ttlMs"] = init.TtlMs,
            ["expiresInMs"] = init.ExpiresInMs,
        };
        if (Options.Qr) result["qrSvg"] = QrSvg(init.PayloadUrl);
        return result;
    }

    public Task<SaveReply> HandleSaveEnvelopeAsync(string body, Lang lang, CancellationToken ct = default) => Saving().HandleEnvelopeAsync(body, lang, ct);
    public Task<SavePoll> PollSaveAsync(string sid, string owner, CancellationToken ct = default) => Saving().PollAsync(sid, owner, ct);
    /// <summary>"Hand over" on the page, see <see cref="SkSave.ApproveAsync"/>.</summary>
    public Task ApproveSaveAsync(string sid, string owner, CancellationToken ct = default) => Saving().ApproveAsync(sid, owner, ct);
    /// <summary>"Decline" on the page, see <see cref="SkSave.DeclineAsync"/>.</summary>
    public Task DeclineSaveAsync(string sid, string owner, CancellationToken ct = default) => Saving().DeclineAsync(sid, owner, ct);

    private SkSave Saving() =>
        Save ?? throw new InvalidOperationException("SkLogin: saving to the vault is not configured (the Save option)");

    private SkDataRequest DataRequest() =>
        Request ?? throw new InvalidOperationException("SkLogin: data requests are not configured (the DataRequest option)");

    /// <summary>Public description of the service for GET target; <paramref name="requestUrl"/> is published
    /// only when data requests are configured.</summary>
    public TargetInfo Target(string loginUrl, string? requestUrl = null) =>
        new(Core.Target, Core.Site, SkLogin.Version, loginUrl, ServerAddress, Identity.KeyCheckDigits(Core_X25519Public()), Request is null ? null : requestUrl);

    private byte[] Core_X25519Public() => Identity.DecodeIdentityAddress(ServerAddress);

    /// <summary>QR without quiet zones, error correction level H (the widget logo sits in the center), sized via viewBox.</summary>
    public static string QrSvg(string payload)
    {
        using var generator = new QRCodeGenerator();
        using var data = generator.CreateQrCode(payload, QRCodeGenerator.ECCLevel.H);
        return new SvgQRCode(data).GetGraphic(1, "#000000", "#ffffff", drawQuietZones: false, sizingMode: SvgQRCode.SizingMode.ViewBoxAttribute);
    }
}

using System.Text.Json;
using System.Text.RegularExpressions;
using Paymastech.SkLogin.Crypto;

namespace Paymastech.SkLogin;

/// <summary>Refusal reason code in the JSON error returned to the app and the browser.</summary>
public static class RefusalCode
{
    public const string BadEnvelope = "bad-envelope";
    public const string BadMeta = "bad-meta";
    public const string InProgress = "in-progress";
    public const string SidExpired = "sid-expired";
    public const string CodeInvalid = "code-invalid";
    /// <summary>Data request: a record of another kind than the one asked for, or values that are not a record.</summary>
    public const string KindMismatch = "kind-mismatch";
    public const string AccessDenied = "access-denied";
    /// <summary>Saving to the vault: the transfer was declined on the page of the site.</summary>
    public const string Declined = "declined";
}

/// <summary>Protocol error: HTTP status, reason code and a message for the user;
/// access-denied also carries the service's refusal reason (for the browser).</summary>
public sealed class LoginException : Exception
{
    public int Status { get; }
    public string Code { get; }
    public string? Reason { get; }

    public LoginException(int status, string code, string message, string? reason = null) : base(message)
    {
        Status = status;
        Code = code;
        Reason = reason;
    }
}

/// <summary>The service's decision on admitting a proven address.</summary>
public sealed class AccessDecision<TUser>
{
    public bool IsGranted { get; }
    public TUser? User { get; }
    /// <summary>Code for the service and the browser (for example unknown, blocked).</summary>
    public string? Reason { get; }
    /// <summary>Per-language message for the user, replacing the generic one.</summary>
    public IReadOnlyDictionary<Lang, string>? Message { get; }

    private AccessDecision(bool granted, TUser? user, string? reason, IReadOnlyDictionary<Lang, string>? message)
    {
        IsGranted = granted;
        User = user;
        Reason = reason;
        Message = message;
    }

    public static AccessDecision<TUser> Granted(TUser user) => new(true, user, null, null);
    public static AccessDecision<TUser> Denied(string reason, IReadOnlyDictionary<Lang, string>? message = null) => new(false, default, reason, message);
}

/// <summary>Who gets in. Called once per sign-in, after the code has been verified.</summary>
public delegate ValueTask<AccessDecision<TUser>> AccessDecider<TUser>(string address);

/// <summary>The request the decision is about: lets the service tie the proven address to the account the
/// request was created for (second factor, binding) and refuse right here, so the app shows the refusal too.</summary>
/// <param name="Sid">The request.</param>
/// <param name="Ctx">The browser that opened the request, as given to InitAsync.</param>
public sealed record AccessRequest(string Sid, RequestContext? Ctx);

/// <summary>Who gets in, knowing the request the address proved. Called once per sign-in, after the code has been verified.</summary>
public delegate ValueTask<AccessDecision<TUser>> RequestAccessDecider<TUser>(string address, AccessRequest request);

public sealed class SkLoginOptions<TUser>
{
    /// <summary>Server identity; its sk1… address goes into the QR next to the site.</summary>
    public required IdentityKeys Identity { get; init; }
    /// <summary>The site: its host (api.example.com), optionally followed by a path when the application does not
    /// own the root of the host (example.com/my_application). The QR carries site=&lt;site&gt;&amp;address=&lt;sk1…&gt;,
    /// the app derives the login endpoint https://&lt;site&gt;/sk/login from it and names the service by it.
    /// The form is checked by <see cref="SkLogin.NormalizeSite"/>. Exactly one of Site and Target.</summary>
    public string? Site { get; init; }
    /// <summary>An embedded target id instead of a site: an app that Secret Keeper knows by name
    /// (its URL and server address are built in). Exactly one of Site and Target.</summary>
    public string? Target { get; init; }
    /// <summary>Other meta.data.target values to accept for a while, for example the embedded id a site had
    /// before it moved to Site (older app builds still send it).</summary>
    public IReadOnlyCollection<string>? LegacyTargets { get; init; }
    /// <summary>Who gets in, by the address alone. Exactly one of Access and AccessByRequest.</summary>
    public AccessDecider<TUser>? Access { get; init; }
    /// <summary>Who gets in, by the address and the request it proved (its sid and the browser that opened it).
    /// Exactly one of Access and AccessByRequest.</summary>
    public RequestAccessDecider<TUser>? AccessByRequest { get; init; }
    public IPendingStore<TUser>? Store { get; init; }
    public TimeSpan Ttl { get; init; } = SkLogin.DefaultSidTtl;
    /// <summary>A request moved to a new state (challenged, authenticated, denied, cancelled): the moment to signal
    /// the page over your own channel (SignalR, SSE, a bus between replicas) instead of waiting for its next poll.
    /// The event carries no user and no session: the page still polls to pick the outcome up. Called after the
    /// change is stored; an exception is ignored.</summary>
    public Func<LoginStateEvent, Task>? OnState { get; init; }
    /// <summary>Context lines for challenge v2; by default IP, browser and OS, plus "Location" when Geo is given.</summary>
    public Describe? Describe { get; init; }
    public GeoLookup? Geo { get; init; }
    /// <summary>Per-language message overrides.</summary>
    public IReadOnlyDictionary<Lang, Messages>? Messages { get; init; }
    public Func<long>? Now { get; init; }
}

/// <param name="Sid">The request.</param>
/// <param name="State">Its new state, as the poll names it: challenged, authenticated, denied, cancelled.</param>
public sealed record LoginStateEvent(string Sid, string State);

/// <param name="Sid">One-time request id.</param>
/// <param name="PayloadUrl">QR string and universal link.</param>
/// <param name="SchemeUrl">The same query on the custom scheme, for the button on the same device.</param>
/// <param name="ExpiresAt">Deadline by the server clock, Unix ms.</param>
/// <param name="TtlMs">Request lifetime, ms.</param>
/// <param name="ExpiresInMs">Time left by the server clock; equals TtlMs here, see <see cref="PollResult{TUser}"/>.</param>
public sealed record InitResult(string Sid, string PayloadUrl, string SchemeUrl, long ExpiresAt, long TtlMs, long ExpiresInMs);

public abstract record EnvelopeReply
{
    /// <summary>Reply to sk-login: the challenge envelope, to be returned as text/plain.</summary>
    public sealed record Challenge(string Armored) : EnvelopeReply;
    /// <summary>Reply to sk-login-code: the code matched and the address was admitted.</summary>
    public sealed record CodeAccepted(string Address) : EnvelopeReply;
    /// <summary>Reply to sk-login-cancel.</summary>
    public sealed record Cancelled : EnvelopeReply;
}

/// <summary>State for the browser: new, challenged, authenticated, denied, cancelled, expired.
/// <paramref name="ExpiresInMs"/> comes with an open request (new, challenged): time left by the server clock, so
/// the browser's countdown follows the server (the TTL restarts on challenged) without comparing clocks.</summary>
public sealed record PollResult<TUser>(string State, TUser? User = default, string? Reason = null, long? ExpiresInMs = null);

public static class SkLogin
{
    public const int Version = 1;
    public const string AuthUrl = "https://secretkeeper.net/auth";
    public const string AuthSchemeUrl = "sk://auth";
    /// <summary>Path the app posts login envelopes to, below the site from the QR.</summary>
    public const string LoginPath = "/sk/login";
    /// <summary>Path the app posts data request envelopes to, below the site from the QR.</summary>
    public const string RequestPath = "/sk/request";
    /// <summary>Path the app posts save envelopes to, below the site from the QR.</summary>
    public const string SavePath = "/sk/save";
    /// <summary>The host part of site as the app accepts it (lib/services/sk_login.dart): ASCII labels of letters,
    /// digits and hyphens, at least one dot, no scheme or port; IP literals and localhost are not
    /// services. IDN hosts go in punycode.</summary>
    public static readonly Regex SiteHostRegex = new(@"^(?=.{1,253}$)(?:[a-z0-9](?:[a-z0-9-]{0,61}[a-z0-9])?\.)+[a-z][a-z0-9-]{0,62}$", RegexOptions.Compiled);
    /// <summary>The optional path part of site, with its leading slash: segments of letters, digits and . _ ~ -,
    /// no . or .. segment, no trailing slash, no percent-encoding, no query.</summary>
    public static readonly Regex SitePathRegex = new(@"^(?:/(?!\.{1,2}(?:/|$))[A-Za-z0-9._~-]+)+$", RegexOptions.Compiled);
    /// <summary>Longest path part of site, the leading slash included.</summary>
    public const int MaxSitePathLength = 64;
    public static readonly TimeSpan DefaultSidTtl = TimeSpan.FromMinutes(2);
    public const int MaxCodeAttempts = 5;
    internal const int CodeLength = 6;

    /// <summary>
    /// site in the form the app accepts, or null: a host (<see cref="SiteHostRegex"/>, lower-cased), optionally
    /// followed by a path (<see cref="SitePathRegex"/>, at most <see cref="MaxSitePathLength"/> characters, case
    /// kept) for an application that does not own the root of the host. The endpoints are
    /// https://&lt;site&gt;/sk/login and https://&lt;site&gt;/sk/request (protocol § 4.5).
    /// </summary>
    public static string? NormalizeSite(string? raw)
    {
        var site = raw?.Trim() ?? string.Empty;
        var slash = site.IndexOf('/');
        var host = (slash < 0 ? site : site[..slash]).ToLowerInvariant();
        var path = slash < 0 ? string.Empty : site[slash..];
        if (!SiteHostRegex.IsMatch(host)) return null;
        if (path.Length > 0 && (path.Length > MaxSitePathLength || !SitePathRegex.IsMatch(path))) return null;
        return host + path;
    }

    /// <summary>meta of login envelopes; challenge is written only for v2 so that v1 envelopes stay unchanged.</summary>
    public static string LoginMeta(string target, string type, string sid, int challenge = Context.ChallengeV1)
    {
        var data = new Dictionary<string, object> { ["target"] = target, ["v"] = Version, ["sid"] = sid };
        if (challenge > Context.ChallengeV1) data["challenge"] = challenge;
        return JsonSerializer.Serialize(new Dictionary<string, object> { ["type"] = type, ["data"] = data });
    }

    public static string StateName(PendingState state) => state switch
    {
        PendingState.New => "new",
        PendingState.Challenged => "challenged",
        PendingState.Authenticated => "authenticated",
        PendingState.Denied => "denied",
        PendingState.Cancelled => "cancelled",
        _ => "used",
    };
}

/// <summary>
/// Sign-in via Secret Keeper, server side (secret_keeper/docs/protocol.md § 4.5).
/// Browser: Init -> QR -> Poll. App: HandleEnvelope(sk-login) -> challenge,
/// HandleEnvelope(sk-login-code) -> admission. Code typed in the browser: SubmitCode.
/// </summary>
public sealed class SkLogin<TUser>
{
    private readonly IdentityKeys _identity;
    private readonly RequestAccessDecider<TUser> _access;
    private readonly IPendingStore<TUser> _store;
    private readonly Describe _describe;
    private readonly Func<LoginStateEvent, Task>? _onState;
    private readonly Func<long> _now;
    private readonly Dictionary<Lang, Messages> _messages;
    private readonly Service _service;

    /// <summary>The service id every envelope's meta.data.target must carry: the site or the embedded id.</summary>
    public string Target => _service.Id;
    /// <summary>The site (host, with its path if any) when configured with Site, otherwise null (embedded target).</summary>
    public string? Site => _service.Site;
    public TimeSpan Ttl { get; }
    public string ServerAddress => _identity.Address;
    public IReadOnlyDictionary<Lang, Messages> Messages => _messages;

    /// <exception cref="ArgumentException">neither or both of Site and Target are set, Site is not in the form
    /// the app accepts, or neither or both of Access and AccessByRequest are set</exception>
    public SkLogin(SkLoginOptions<TUser> options)
    {
        _onState = options.OnState;
        _identity = options.Identity;
        _service = new Service(options.Site, options.Target, options.LegacyTargets, nameof(options));
        if ((options.Access is null) == (options.AccessByRequest is null))
            throw new ArgumentException("SkLogin: set exactly one of Access (by the address) or AccessByRequest (by the address and the request)", nameof(options));
        var byAddress = options.Access;
        _access = options.AccessByRequest ?? ((address, _) => byAddress!(address));
        Ttl = options.Ttl;
        _now = options.Now ?? (() => DateTimeOffset.UtcNow.ToUnixTimeMilliseconds());
        _store = options.Store ?? new MemoryPendingStore<TUser>(_now);
        _messages = new Dictionary<Lang, Messages>
        {
            [Lang.En] = options.Messages?.GetValueOrDefault(Lang.En) ?? global::Paymastech.SkLogin.Messages.En,
            [Lang.Ru] = options.Messages?.GetValueOrDefault(Lang.Ru) ?? global::Paymastech.SkLogin.Messages.Ru,
        };
        var geo = options.Geo;
        _describe = options.Describe ?? ((ctx, lang) => Context.Describe(ctx, lang, _messages[lang], geo));
    }

    /// <summary>Step 1: a new request; <paramref name="ctx"/> is the browser that opened it.</summary>
    public async Task<InitResult> InitAsync(RequestContext? ctx = null, CancellationToken ct = default)
    {
        var sid = Wire.NewSid();
        var createdAt = _now();
        var expiresAt = createdAt + Wire.Ms(Ttl);
        var entry = new Pending<TUser> { Sid = sid, CreatedAt = createdAt, ExpiresAt = expiresAt, State = PendingState.New, Ctx = ctx };
        await _store.SetAsync(entry, Lifetime(entry), ct: ct);
        var query = _service.Query(sid, ServerAddress);
        return new InitResult(sid, $"{SkLogin.AuthUrl}?{query}", $"{SkLogin.AuthSchemeUrl}?{query}", expiresAt, Wire.Ms(Ttl), Wire.Ms(Ttl));
    }

    /// <summary>meta.data.target of an incoming envelope is for this service (Target or one of LegacyTargets).</summary>
    public bool Accepts(string? target) => _service.Accepts(target);

    /// <summary>Steps 3-4: an envelope from the app (request, code or cancel). <paramref name="lang"/>: language of the refusal message.</summary>
    /// <exception cref="LoginException">status, code and message for the JSON error</exception>
    public async Task<EnvelopeReply> HandleEnvelopeAsync(string body, Lang lang = Lang.En, CancellationToken ct = default)
    {
        var (sender, content) = Wire.Open(_identity, body);
        var meta = Wire.ParseMeta(content.Meta, _service);

        switch (meta.Type)
        {
            case "sk-login":
                return await ChangeAsync<EnvelopeReply>(meta.Sid, entry =>
                {
                    if (entry.State != PendingState.New)
                        throw new LoginException(409, RefusalCode.InProgress, "this sign-in request is already in progress");
                    entry.State = PendingState.Challenged;
                    entry.Sender = sender;
                    entry.Code = Wire.GenerateCode();
                    entry.ExpiresAt = _now() + Wire.Ms(Ttl);
                    var (plaintext, cv) = Context.ChallengePlaintext(entry.Code, entry.Ctx, lang, meta.Challenge, _describe);
                    var challenge = Envelope.Encrypt(_identity, sender, plaintext, SkLogin.LoginMeta(Target, "sk-login-challenge", entry.Sid, cv), _now());
                    return Task.FromResult(Change<EnvelopeReply>.Set(() => new EnvelopeReply.Challenge(challenge)));
                }, ct);
            case "sk-login-code":
            {
                // The code matched: the address is proven, so decide on admission right here so that a refusal
                // reaches the app. The decision is asked once, however many times the write is retried.
                AccessDecision<TUser>? decision = null;
                return await ChangeAsync<EnvelopeReply>(meta.Sid, async entry =>
                {
                    if (entry.State != PendingState.Challenged || entry.Sender != sender)
                        throw new LoginException(409, RefusalCode.InProgress, "no challenge is waiting for this sender");
                    if (!Wire.CodeMatches(entry.Code, content.Text)) return Wire.WrongCode<EnvelopeReply>(++entry.CodeAttempts);
                    decision ??= await _access(sender, new AccessRequest(entry.Sid, entry.Ctx));
                    entry.Code = null;
                    if (!decision.IsGranted) return Refuse<EnvelopeReply>(entry, decision, lang);
                    entry.State = PendingState.Authenticated;
                    entry.User = decision.User;
                    return Change<EnvelopeReply>.Set(() => new EnvelopeReply.CodeAccepted(sender));
                }, ct);
            }
            case "sk-login-cancel":
                // Only the sender of the request may cancel, and only while we are waiting for the code.
                return await ChangeAsync<EnvelopeReply>(meta.Sid, entry =>
                {
                    if (entry.State != PendingState.Challenged || entry.Sender != sender)
                        throw new LoginException(409, RefusalCode.InProgress, "nothing to cancel for this sender");
                    entry.State = PendingState.Cancelled;
                    entry.Code = null;
                    return Task.FromResult(Change<EnvelopeReply>.Set(() => new EnvelopeReply.Cancelled()));
                }, ct);
            default:
                throw new LoginException(400, RefusalCode.BadMeta, $"unexpected envelope type: {meta.Type}");
        }
    }

    /// <summary>Code typed into the browser: the admitted user is returned immediately and the request is closed.</summary>
    /// <exception cref="LoginException">wrong code (400/410) or refusal (403)</exception>
    public Task<TUser> SubmitCodeAsync(string sid, string code, Lang lang = Lang.En, CancellationToken ct = default)
    {
        AccessDecision<TUser>? decision = null;
        return ChangeAsync<TUser>(sid, async entry =>
        {
            if (entry.State != PendingState.Challenged || entry.Sender is null)
                throw new LoginException(409, RefusalCode.InProgress, "no challenge is waiting for this request");
            if (!Wire.CodeMatches(entry.Code, code)) return Wire.WrongCode<TUser>(++entry.CodeAttempts);
            decision ??= await _access(entry.Sender, new AccessRequest(entry.Sid, entry.Ctx));
            entry.Code = null;
            if (!decision.IsGranted) return Refuse<TUser>(entry, decision, lang);
            var user = decision.User!;
            entry.State = PendingState.Used;
            return Change<TUser>.Drop(() => user);
        }, ct);
    }

    /// <summary>Polling from the browser. authenticated is returned once (with the user): the request is deleted
    /// under its revision, so of two polls with the same sid only one gets a session.</summary>
    public async Task<PollResult<TUser>> PollAsync(string sid, CancellationToken ct = default)
    {
        var entry = await _store.GetAsync(sid, ct);
        var now = _now();
        var ttl = Wire.Ms(Ttl);
        if (entry is null || entry.ExpiresAt + ttl < now || entry.State == PendingState.Used) return new PollResult<TUser>("expired");
        var open = entry.State is PendingState.New or PendingState.Challenged;
        if (open && entry.ExpiresAt < now) return new PollResult<TUser>("expired");
        if (entry.State == PendingState.Authenticated)
        {
            // Nothing changes an admitted request but the poll that takes it.
            if (!await _store.DeleteAsync(sid, entry.Rev, ct)) return new PollResult<TUser>("expired");
            return new PollResult<TUser>("authenticated", entry.User);
        }
        if (entry.State == PendingState.Denied) return new PollResult<TUser>("denied", default, entry.Denied);
        if (open) return new PollResult<TUser>(SkLogin.StateName(entry.State), ExpiresInMs: entry.ExpiresAt - now);
        return new PollResult<TUser>(SkLogin.StateName(entry.State));
    }

    /// <summary>The service refused a proven address: the request stays as denied for the browser, the caller
    /// gets 403 with a message in <paramref name="lang"/>.</summary>
    private Change<T> Refuse<T>(Pending<TUser> entry, AccessDecision<TUser> decision, Lang lang)
    {
        entry.State = PendingState.Denied;
        entry.Denied = decision.Reason;
        var message = decision.Message?.GetValueOrDefault(lang) ?? decision.Message?.GetValueOrDefault(Lang.En) ?? _messages[lang].AccessDenied;
        return Change<T>.Set(() => throw new LoginException(403, RefusalCode.AccessDenied, message, decision.Reason));
    }

    /// <summary>One change of a live request, see <see cref="Wire.ChangeAsync"/>; a new state is reported to OnState.</summary>
    private Task<T> ChangeAsync<T>(string sid, Func<Pending<TUser>, Task<Change<T>>> step, CancellationToken ct)
    {
        var before = PendingState.New;
        return Wire.ChangeAsync(
            _store,
            () => LiveAsync(sid, ct),
            Lifetime,
            entry =>
            {
                before = entry.State;
                return step(entry);
            },
            entry => entry.State == before ? Task.CompletedTask : Wire.ReportAsync(_onState, new LoginStateEvent(sid, SkLogin.StateName(entry.State))),
            ct);
    }

    private async Task<Pending<TUser>> LiveAsync(string sid, CancellationToken ct)
    {
        var entry = await _store.GetAsync(sid, ct);
        if (entry is null || entry.ExpiresAt < _now() || entry.State == PendingState.Used)
            throw new LoginException(404, RefusalCode.SidExpired, "sign-in request expired, refresh the QR code");
        return entry;
    }

    /// <summary>The entry lives one TTL past its deadline: the browser still has to pick up a resolved request.</summary>
    private TimeSpan Lifetime(Pending<TUser> entry) => TimeSpan.FromMilliseconds(Math.Max(0, entry.ExpiresAt + Wire.Ms(Ttl) - _now()));
}

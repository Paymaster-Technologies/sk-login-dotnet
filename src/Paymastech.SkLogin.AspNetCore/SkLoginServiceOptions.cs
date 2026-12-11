using Microsoft.AspNetCore.Http;
using Paymastech.SkLogin.Crypto;

namespace Paymastech.SkLogin.AspNetCore;

/// <summary>
/// What the service does when the browser learns about admission (status with
/// authenticated, or a manually typed code): set a cookie, issue a token, etc.
/// The returned object (anonymous type, record or dictionary) is merged into the
/// JSON response to the browser; the widget passes it to onSuccess. null if there
/// is nothing to add.
/// </summary>
public delegate ValueTask<object?> OnAuthenticated<TUser>(TUser user, HttpContext http);

/// <summary>
/// Which page session a data request belongs to: a key of that session (for example
/// <see cref="SkDataRequest.OwnerKey"/> over the session cookie). Only this owner receives the values on
/// request/status. null means no session: the routes answer 401.
/// </summary>
public delegate ValueTask<string?> DataRequestOwner(HttpContext http);

/// <summary>
/// Lines about a data request of <paramref name="kind"/> for the app's consent screen: what the data is for
/// (the shop, the amount, the order). Take them from your own data about the session, never from the request
/// body. null or an empty list: the browser context only.
/// </summary>
public delegate ValueTask<IReadOnlyList<ContextItem>?> DataRequestItems(HttpContext http, string kind);

/// <summary>Data requests from the Secret Keeper vault (protocol § 4.6). Without this option the data
/// request routes answer 404 not-configured.</summary>
public sealed class SkDataRequestServiceOptions
{
    public required DataRequestOwner Owner { get; set; }
    /// <summary>What the data is for: lines the app shows as they are on its consent screen, after the service
    /// name and before the browser context. Called on request/init. Localize them yourself.</summary>
    public DataRequestItems? Items { get; set; }
    /// <summary>Request store; in-process memory by default (single replica). Several replicas need a shared
    /// one: RedisDataRequestStore of Paymastech.SkLogin.Redis.</summary>
    public IDataRequestStore? Store { get; set; }
    /// <summary>A data request moved to a new state (challenged, filled, cancelled): the moment to signal the
    /// page over your own channel (SignalR, SSE, a bus between replicas). The event has the sid, the state and
    /// the owner key (to address the signal), never the values: the page gets them from request/status with its
    /// session, so only the owner does. Called after the change is stored; an exception is ignored.</summary>
    public Func<DataStateEvent, Task>? OnState { get; set; }
    /// <summary>Request lifetime; the sign-in <see cref="SkLoginServiceOptions{TUser}.Ttl"/> by default.</summary>
    public TimeSpan? Ttl { get; set; }
    /// <summary>Test mode, for a staging environment: the QR carries mode=test and the app sends the values
    /// partly masked, so real records do not reach the stand; request/status then answers with masked: true.
    /// Off by default.</summary>
    public bool TestMode { get; set; }
    /// <summary>Body limit of POST /sk/request; a vault record is a few kilobytes.</summary>
    public int MaxBodyBytes { get; set; } = 64 * 1024;
}

/// <summary>Who the service is to the app. Exactly one of <see cref="Site"/> and <see cref="Id"/>.</summary>
public sealed class SkLoginTarget
{
    /// <summary>The site: its host (for example api.example.com), optionally followed by a path when the
    /// application does not own the root of the host (example.com/my_application: an IIS virtual
    /// application, UsePathBase, a reverse proxy location). The QR carries site=&lt;site&gt;&amp;address=&lt;sk1…&gt;
    /// and the app posts envelopes to https://&lt;site&gt;/sk/login and https://&lt;site&gt;/sk/request, so those
    /// URLs must reach the routes MapSkLogin maps at the root of the application. The host is lower-cased
    /// (bare ASCII, IDN in punycode); the form is checked by <see cref="SkLogin.NormalizeSite"/>.</summary>
    public string? Site { get; init; }
    /// <summary>An embedded target id instead of a site: an app whose URL and server address are built into
    /// Secret Keeper. The QR then carries target=&lt;id&gt;.</summary>
    public string? Id { get; init; }
    /// <summary>Other meta.data.target values to accept for a while: the embedded id the site had before it
    /// moved to Site (older app builds still send it, to the old login route).</summary>
    public IReadOnlyCollection<string>? LegacyTargets { get; init; }
    /// <summary>Public origin of a service with an embedded <see cref="Id"/>, for GET target (for example
    /// https://api.example.com); without it, built from the request's Host and X-Forwarded-Proto. A service
    /// with <see cref="Site"/> does not need it: its URLs follow from the site.</summary>
    public string? PublicUrl { get; init; }
}

public sealed class SkLoginServiceOptions<TUser>
{
    /// <summary>BIP-39 mnemonic of the server identity (a secret: env or vault). Alternatively <see cref="Identity"/>.</summary>
    public string? Mnemonic { get; set; }
    public IdentityKeys? Identity { get; set; }
    public SkLoginTarget? Target { get; set; }
    /// <summary>Who gets in. Called once per sign-in, after the code has been verified.</summary>
    public AccessDecider<TUser>? Access { get; set; }
    public OnAuthenticated<TUser>? OnAuthenticated { get; set; }
    /// <summary>Request store; in-process memory by default (single replica). Several replicas need a shared
    /// one: RedisPendingStore of Paymastech.SkLogin.Redis.</summary>
    public IPendingStore<TUser>? Store { get; set; }
    /// <summary>A sign-in request moved to a new state (challenged, authenticated, denied, cancelled): the moment
    /// to signal the page over your own channel (SignalR, SSE, a bus between replicas) instead of waiting for its
    /// next poll. The event has the sid and the state, no user and no session: the page still calls status to
    /// pick the outcome up. Called after the change is stored; an exception is ignored.</summary>
    public Func<LoginStateEvent, Task>? OnState { get; set; }
    public TimeSpan Ttl { get; set; } = SkLogin.DefaultSidTtl;
    public Describe? Describe { get; set; }
    public GeoLookup? Geo { get; set; }
    public IReadOnlyDictionary<Lang, Messages>? Messages { get; set; }
    /// <summary>Take the browser IP for the request context from X-Forwarded-For. Set to false when the
    /// application runs without a proxy, or when UseForwardedHeaders already rewrites the connection address:
    /// the IP is then Connection.RemoteIpAddress.</summary>
    public bool TrustProxy { get; set; } = true;
    /// <summary>How many of your own proxies stand in front of the application (with <see cref="TrustProxy"/>):
    /// 1 takes the last X-Forwarded-For entry, 2 (a balancer and an ingress behind it) the second from the end.</summary>
    public int TrustedProxies { get; set; } = 1;
    /// <summary>Return the QR as SVG from init (for the widget).</summary>
    public bool Qr { get; set; } = true;
    /// <summary>Envelope body limit; real envelopes are a few hundred bytes.</summary>
    public int MaxBodyBytes { get; set; } = 16 * 1024;
    /// <summary>Data requests (protocol § 4.6): POST /sk/request for the app, request/init and request/status
    /// for the page. Off (the routes answer 404) until set.</summary>
    public SkDataRequestServiceOptions? DataRequest { get; set; }

    internal SkLoginOptions<TUser> ToCore()
    {
        var identity = Identity
            ?? (Mnemonic is not null ? Crypto.Identity.FromMnemonic(Mnemonic) : throw new InvalidOperationException("SkLogin: set Mnemonic or Identity"));
        if (Target is null) throw new InvalidOperationException("SkLogin: Target is required");
        if (Access is null) throw new InvalidOperationException("SkLogin: Access is required");
        return new SkLoginOptions<TUser>
        {
            Identity = identity,
            Site = Target.Site,
            Target = Target.Id,
            LegacyTargets = Target.LegacyTargets,
            Access = Access,
            Store = Store,
            OnState = OnState,
            Ttl = Ttl,
            Describe = Describe,
            Geo = Geo,
            Messages = Messages,
        };
    }

    /// <summary>The data request core over the same identity and service as sign-in; null without <see cref="DataRequest"/>.</summary>
    internal SkDataRequest? ToDataRequest(IdentityKeys identity)
    {
        if (DataRequest is null) return null;
        return new SkDataRequest(new SkDataRequestOptions
        {
            Identity = identity,
            Site = Target!.Site,
            Target = Target.Id,
            LegacyTargets = Target.LegacyTargets,
            Store = DataRequest.Store,
            OnState = DataRequest.OnState,
            Ttl = DataRequest.Ttl ?? Ttl,
            TestMode = DataRequest.TestMode,
            Describe = Describe,
            Geo = Geo,
            Messages = Messages,
        });
    }
}

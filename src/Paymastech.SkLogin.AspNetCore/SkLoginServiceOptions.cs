using System.Text.Json;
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
/// Which page session a data request or a save request belongs to: a key of that session (for example
/// <see cref="SkDataRequest.OwnerKey"/> over the session cookie). Only this owner receives the values on
/// request/status, and only it sees and confirms a save request. null means no session: the routes answer 401.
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

/// <summary>What a page hands to the person: the answer of <see cref="SkSaveServiceOptions.Offer"/>.</summary>
/// <param name="Records">The records for the vault.</param>
/// <param name="Address">The Secret Keeper address the person signed in with: only this profile gets the
/// records, and it gets them without a confirmation on the page. Without it the page shows a code with
/// "Hand over" and "Decline".</param>
/// <param name="Items">Lines about the request for the app's screen, before the browser context.</param>
public sealed record SaveOffer(IReadOnlyList<SaveRecord> Records, string? Address = null, IReadOnlyList<ContextItem>? Items = null);

/// <summary>
/// What to hand over, for save/init: the records come from your own data for this session,
/// <paramref name="payload"/> (the JSON object the page posted; an undefined element when it posted none) only
/// says which of them the person asked for. null means there is nothing to hand over: 404 nothing-to-save.
/// </summary>
public delegate ValueTask<SaveOffer?> SaveOfferFor(HttpContext http, JsonElement payload);

/// <summary>Saving to the vault (protocol § 4.8, a draft). Without this option the save routes answer
/// 404 not-configured.</summary>
public sealed class SkSaveServiceOptions
{
    public required DataRequestOwner Owner { get; set; }
    /// <summary>What to hand over, called on save/init. A service that starts the request from its own
    /// controller calls <see cref="SkLoginService{TUser}.InitSaveAsync"/> and does not need it: save/init
    /// then answers 404 not-configured.</summary>
    public SaveOfferFor? Offer { get; set; }
    /// <summary>Request store; in-process memory by default (single replica). Several replicas need a shared
    /// one: RedisSaveStore of Paymastech.SkLogin.Redis. The records live in it until the app takes them.</summary>
    public ISaveStore? Store { get; set; }
    /// <summary>A save request moved to a new state: the moment to signal the page over your own channel. The
    /// event has the sid, the state and the owner key, never the records or the code. Called after the change
    /// is stored; an exception is ignored.</summary>
    public Func<SaveStateEvent, Task>? OnState { get; set; }
    /// <summary>Request lifetime; the sign-in <see cref="SkLoginServiceOptions{TUser}.Ttl"/> by default.</summary>
    public TimeSpan? Ttl { get; set; }
    /// <summary>Body limit of POST /sk/save; the app's envelopes carry no data.</summary>
    public int MaxBodyBytes { get; set; } = 16 * 1024;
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
    /// <summary>Who gets in, by the address alone. Called once per sign-in, after the code has been verified.
    /// Exactly one of Access and AccessByRequest.</summary>
    public AccessDecider<TUser>? Access { get; set; }
    /// <summary>Who gets in, by the address and the request it proved (its sid and the browser that opened it):
    /// for a service that ties the sign-in to an account it already knows. Exactly one of Access and AccessByRequest.</summary>
    public RequestAccessDecider<TUser>? AccessByRequest { get; set; }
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
    /// <summary>Saving to the vault (protocol § 4.8, a draft): POST /sk/save for the app, save/init,
    /// save/status, save/approve and save/decline for the page. Off (the routes answer 404) until set.</summary>
    public SkSaveServiceOptions? Save { get; set; }

    internal SkLoginOptions<TUser> ToCore()
    {
        var identity = Identity
            ?? (Mnemonic is not null ? Crypto.Identity.FromMnemonic(Mnemonic) : throw new InvalidOperationException("SkLogin: set Mnemonic or Identity"));
        if (Target is null) throw new InvalidOperationException("SkLogin: Target is required");
        if ((Access is null) == (AccessByRequest is null)) throw new InvalidOperationException("SkLogin: set exactly one of Access and AccessByRequest");
        return new SkLoginOptions<TUser>
        {
            Identity = identity,
            Site = Target.Site,
            Target = Target.Id,
            LegacyTargets = Target.LegacyTargets,
            Access = Access,
            AccessByRequest = AccessByRequest,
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

    /// <summary>The save core over the same identity and service as sign-in; null without <see cref="Save"/>.</summary>
    internal SkSave? ToSave(IdentityKeys identity)
    {
        if (Save is null) return null;
        return new SkSave(new SkSaveOptions
        {
            Identity = identity,
            Site = Target!.Site,
            Target = Target.Id,
            LegacyTargets = Target.LegacyTargets,
            Store = Save.Store,
            OnState = Save.OnState,
            Ttl = Save.Ttl ?? Ttl,
            Describe = Describe,
            Geo = Geo,
            Messages = Messages,
        });
    }
}

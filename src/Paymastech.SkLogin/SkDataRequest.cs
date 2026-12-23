using System.Security.Cryptography;
using System.Text;
using System.Text.Json;
using Paymastech.SkLogin.Crypto;

namespace Paymastech.SkLogin;

/// <summary>
/// Vault record types and their request dictionaries (protocol § 4.6): the keys a service may receive,
/// not every field of the record. The card security code (cvv) stays in the vault and is never handed
/// over: the payer types it on the page. A request can be narrowed to a part of the dictionary
/// (fields), never widened.
/// </summary>
public static class Kinds
{
    public const string LoginPassword = "login-password";
    public const string CardDetails = "card-details";
    public const string PersonalData = "personal-data";

    public static IReadOnlyList<string> Ids { get; } = Array.AsReadOnly(new[] { LoginPassword, CardDetails, PersonalData });

    public static IReadOnlyDictionary<string, IReadOnlyList<string>> All { get; } = new Dictionary<string, IReadOnlyList<string>>
    {
        [LoginPassword] = Array.AsReadOnly(new[] { "site", "login", "password" }),
        [CardDetails] = Array.AsReadOnly(new[] { "holder", "pan", "exp", "billingAddress" }),
        [PersonalData] = Array.AsReadOnly(new[] { "name", "birthdate", "phone", "email", "address" }),
    };

    public static bool IsKind(string? value) => value is not null && All.ContainsKey(value);

    /// <summary>
    /// The request set for <paramref name="kind"/>: the whole dictionary, or the keys the site asked for, in
    /// dictionary order. No list and an empty list both mean the whole dictionary: the site narrowed nothing.
    /// null when <paramref name="asked"/> names a key outside the dictionary (cvv included): the protocol
    /// does not hand that over, and the app refuses such a link.
    /// </summary>
    /// <exception cref="ArgumentException"><paramref name="kind"/> is not a record type</exception>
    public static IReadOnlyList<string>? RequestFields(string kind, IEnumerable<string>? asked = null)
    {
        if (!All.TryGetValue(kind, out var dictionary))
            throw new ArgumentException($"SkDataRequest: unknown kind \"{kind}\" (expected one of {string.Join(", ", Ids)})", nameof(kind));
        if (asked is null) return dictionary;
        var keys = asked.ToHashSet();
        if (!keys.All(dictionary.Contains)) return null;
        return keys.Count == 0 ? dictionary : dictionary.Where(keys.Contains).ToList();
    }

    /// <summary>Same, for the JSON value of fields a page sent: anything but a list of strings is null.</summary>
    public static IReadOnlyList<string>? RequestFields(string kind, JsonElement asked)
    {
        if (asked.ValueKind != JsonValueKind.Array) return null;
        var keys = new List<string>();
        foreach (var item in asked.EnumerateArray())
        {
            if (item.ValueKind != JsonValueKind.String) return null;
            keys.Add(item.GetString()!);
        }
        return RequestFields(kind, keys);
    }

    /// <summary>The service's own type (protocol § 4.6, a draft): a type name of a save packet with a colon in
    /// it, <c>&lt;host&gt;:&lt;name&gt;</c>. A request of this kind asks back a record the site gave to the vault
    /// under that type.</summary>
    public static bool IsOwnType(string? value) => SavePacket.IsOwnType(value);

    /// <summary>The request set of a request for the service's own type: the key names wanted, in the order
    /// given, without repeats. No list and an empty list both mean the whole record. null when a name is not
    /// a field key by the rules of the packet, or there are more names than a record has fields.</summary>
    public static IReadOnlyList<string>? OwnTypeFields(IEnumerable<string>? asked = null)
    {
        if (asked is null) return Array.Empty<string>();
        var set = new List<string>();
        foreach (var key in asked)
        {
            if (!SavePacket.IsFieldKey(key)) return null;
            if (!set.Contains(key)) set.Add(key);
        }
        return set.Count > SaveLimits.Fields ? null : set;
    }

    /// <summary>The request set for a kind of either sort: a dictionary kind (<see cref="RequestFields(string, IEnumerable{string}?)"/>)
    /// or the service's own type (<see cref="OwnTypeFields"/>). null when <paramref name="kind"/> is neither,
    /// or <paramref name="asked"/> does not fit it.</summary>
    public static IReadOnlyList<string>? RequestSet(string? kind, IEnumerable<string>? asked = null)
    {
        if (IsKind(kind)) return RequestFields(kind!, asked);
        return IsOwnType(kind) ? OwnTypeFields(asked) : null;
    }

    /// <summary>Same, for the JSON value of fields a page sent: anything but a list of strings is null.</summary>
    public static IReadOnlyList<string>? RequestSet(string? kind, JsonElement asked)
    {
        if (asked.ValueKind != JsonValueKind.Array) return null;
        var keys = new List<string>();
        foreach (var item in asked.EnumerateArray())
        {
            if (item.ValueKind != JsonValueKind.String) return null;
            keys.Add(item.GetString()!);
        }
        return RequestSet(kind, keys);
    }
}

public enum DataRequestState
{
    New,
    Challenged,
    Filled,
    Cancelled,
    Used,
}

/// <summary>Data request keyed by sid. A flat object, serialized to JSON for an external store.
/// The values sit in it from the app's sk-data envelope until the first poll that returns them:
/// never log an entry and keep it no longer than the ttl the store is given.</summary>
public sealed class DataPending : ISidEntry
{
    public required string Sid { get; set; }
    public long Rev { get; set; }
    /// <summary>A dictionary kind or the service's own type.</summary>
    public required string Kind { get; set; }
    /// <summary>The request set: the keys the app may send, in dictionary order; for the service's own type
    /// the key names wanted, empty for the whole record.</summary>
    public required List<string> Fields { get; set; }
    /// <summary>The page session that opened the request: only it receives the values.</summary>
    public required string Owner { get; set; }
    public long CreatedAt { get; set; }
    public long ExpiresAt { get; set; }
    public DataRequestState State { get; set; }
    /// <summary>The browser that opened the request (challenge v2).</summary>
    public RequestContext? Ctx { get; set; }
    /// <summary>The service's lines about the request (challenge v2), before the context.</summary>
    public List<ContextItem>? Items { get; set; }
    public string? Sender { get; set; }
    public string? Code { get; set; }
    public int CodeAttempts { get; set; }
    /// <summary>Field values after step 3 (Filled), until the first poll.</summary>
    public Dictionary<string, string>? Values { get; set; }
    /// <summary>The record that came back (the service's own type), until the first poll.</summary>
    public SaveRecord? Record { get; set; }
    /// <summary>The app sent the values masked (test mode): they are not real data.</summary>
    public bool Masked { get; set; }
    public long? FilledAt { get; set; }

    internal DataPending Copy() => (DataPending)MemberwiseClone();
}

/// <summary>Store of data requests, see <see cref="ISidStore{TEntry}"/>. Between the app's envelope and the
/// page's poll an entry holds the values the user sent: a shared store must honour the ttl.</summary>
public interface IDataRequestStore : ISidStore<DataPending>
{
}

/// <summary>In-process memory: expired entries are swept on every access. Hands out and keeps copies, as a shared store does.</summary>
public sealed class MemoryDataRequestStore : IDataRequestStore
{
    private readonly MemorySidStore<DataPending> _items;

    public MemoryDataRequestStore(Func<long>? now = null)
    {
        _items = new MemorySidStore<DataPending>(entry => entry.Copy(), now);
    }

    public int Count => _items.Count;

    public Task<DataPending?> GetAsync(string sid, CancellationToken ct = default) => Task.FromResult(_items.Get(sid));

    public Task<bool> SetAsync(DataPending entry, TimeSpan ttl, long? expectedRev = null, CancellationToken ct = default) =>
        Task.FromResult(_items.Set(entry, ttl, expectedRev));

    public Task<bool> DeleteAsync(string sid, long? expectedRev = null, CancellationToken ct = default) =>
        Task.FromResult(_items.Delete(sid, expectedRev));
}

public sealed class SkDataRequestOptions
{
    /// <summary>Server identity: the same one as for sign-in.</summary>
    public required IdentityKeys Identity { get; init; }
    /// <summary>The site, as in <see cref="SkLoginOptions{TUser}.Site"/>: the app posts the envelopes to
    /// https://&lt;site&gt;/sk/request. Exactly one of Site and Target.</summary>
    public string? Site { get; init; }
    /// <summary>An embedded target id instead of a site. Exactly one of Site and Target.</summary>
    public string? Target { get; init; }
    /// <summary>Other meta.data.target values to accept for a while.</summary>
    public IReadOnlyCollection<string>? LegacyTargets { get; init; }
    public IDataRequestStore? Store { get; init; }
    /// <summary>Request lifetime; restarts when the app scans (challenged), as in sign-in.</summary>
    public TimeSpan Ttl { get; init; } = SkLogin.DefaultSidTtl;
    /// <summary>Test mode (protocol § 4.6), for a staging environment: the link carries mode=test and the app
    /// sends the values partly masked (4111 1111 1111 1111 arrives as 41** **** **** **11), so real records
    /// do not reach the stand. Off by default.</summary>
    public bool TestMode { get; init; }
    /// <summary>A request moved to a new state (challenged, filled, cancelled): the moment to signal the page over
    /// your own channel (SignalR, SSE, a bus between replicas) instead of waiting for its next poll. The event
    /// carries no values: the page still polls with its session to get them, so only the owner does. Called after
    /// the change is stored; an exception is ignored.</summary>
    public Func<DataStateEvent, Task>? OnState { get; init; }
    /// <summary>Context lines for challenge v2; by default IP, browser and OS, plus "Location" when Geo is given.</summary>
    public Describe? Describe { get; init; }
    public GeoLookup? Geo { get; init; }
    /// <summary>Per-language message overrides (kind mismatch, context labels).</summary>
    public IReadOnlyDictionary<Lang, Messages>? Messages { get; init; }
    public Func<long>? Now { get; init; }
}

/// <param name="Sid">The request.</param>
/// <param name="State">Its new state, as the poll names it: challenged, filled, cancelled.</param>
/// <param name="Owner">The page session that opened the request (the key given to InitAsync), to address the signal.</param>
public sealed record DataStateEvent(string Sid, string State, string Owner);

/// <param name="Sid">One-time request id.</param>
/// <param name="Kind">Record type.</param>
/// <param name="Fields">The request set: what the app will show on its consent screen.</param>
/// <param name="PayloadUrl">Link for the QR (another device).</param>
/// <param name="SchemeUrl">sk:// link for a button on the same device.</param>
/// <param name="ExpiresAt">Deadline, Unix ms.</param>
/// <param name="TtlMs">Request lifetime, ms.</param>
/// <param name="ExpiresInMs">Time left by the server clock (equals TtlMs here).</param>
public sealed record DataRequestInit(string Sid, string Kind, IReadOnlyList<string> Fields, string PayloadUrl, string SchemeUrl, long ExpiresAt, long TtlMs, long ExpiresInMs);

public abstract record DataReply
{
    /// <summary>Reply to sk-data-request: the challenge envelope, to be returned as text/plain.</summary>
    public sealed record Challenge(string Armored) : DataReply;
    /// <summary>Reply to sk-data: the code matched, the values wait for the page.</summary>
    public sealed record Filled(string Address) : DataReply;
    /// <summary>Reply to sk-data-cancel.</summary>
    public sealed record Cancelled : DataReply;
}

/// <summary>State for the page: new, challenged (with <paramref name="ExpiresInMs"/>, time left by the server
/// clock), cancelled, expired, or filled with the values, once. <paramref name="Masked"/>: the app sent the
/// values partly masked (test mode), they are not real data. <paramref name="Record"/>: the request was for
/// the service's own type, the record the site gave to the vault came back; <paramref name="Values"/> then
/// holds the values of its fields that have a key.</summary>
public sealed record DataRequestPoll(
    string State,
    long? ExpiresInMs = null,
    IReadOnlyDictionary<string, string>? Values = null,
    string? Sender = null,
    long? FilledAt = null,
    bool Masked = false,
    SaveRecord? Record = null);

/// <summary>
/// Data request from the Secret Keeper vault, server side (secret_keeper/docs/protocol.md § 4.6).
/// The service asks for a record of a kind (a card, a login, personal data) and the app hands it over
/// in an sk-data envelope. The envelopes mirror sign-in; the data travels only in the third.
///
/// 1. A page with a session calls Init(kind, owner, ctx, fields): a one-time sid and the payload
///    https://secretkeeper.net/request?v=1&amp;sid=…&amp;site=&lt;site&gt;&amp;address=&lt;sk1…&gt;&amp;kind=…
///    (a QR for another device, sk://request?… for the same one); the app derives the endpoint
///    https://&lt;site&gt;/sk/request. fields narrows the request to a part of the kind dictionary.
/// 2. The app POSTs an sk-data-request envelope; the reply is an sk-data-challenge envelope with a
///    one-time code (challenge v2 with the browser context when the app asks for it, after the lines
///    the service gave to Init about the request itself: the shop, the amount).
/// 3. The app POSTs an sk-data envelope: the code in meta.data.code, the values as JSON in text.
///    Code matched: the values of the keys issued for the sid wait in the store (any other key is
///    ignored, the card CVV of older app builds included), state filled.
/// 4. The page polls: on filled it receives the values once and the request is wiped; another
///    session never sees the request.
///
/// The service's own type (a draft): a kind with a colon, <c>&lt;host&gt;:&lt;name&gt;</c>, asks back a record the
/// site gave to the vault under that type (protocol § 4.8). fields are then the key names wanted. The
/// app offers only the records this site saved under this type and sends one as a packet with that one
/// record; the server checks the packet (one record, the type issued for the sid), keeps the requested
/// fields and the poll carries the record.
///
/// There is no access list: such a form usually lives on a page without sign-in, any address may hand
/// over a record. The values live only in the store until the first poll that returns them: never log
/// them and never persist them.
/// </summary>
public sealed class SkDataRequest
{
    /// <summary>Secret Keeper dispatcher page for data requests: universal link.</summary>
    public const string RequestUrl = "https://secretkeeper.net/request";
    /// <summary>Custom app scheme for the button on the same device.</summary>
    public const string RequestSchemeUrl = "sk://request";

    private readonly IdentityKeys _identity;
    private readonly Service _service;
    private readonly IDataRequestStore _store;
    private readonly Describe _describe;
    private readonly Func<DataStateEvent, Task>? _onState;
    private readonly Func<long> _now;
    private readonly Dictionary<Lang, Messages> _messages;

    /// <summary>The site or the embedded target id: what meta.data.target carries.</summary>
    public string Target => _service.Id;
    public string? Site => _service.Site;
    public TimeSpan Ttl { get; }
    /// <summary>The links ask the app for masked values (mode=test).</summary>
    public bool TestMode { get; }
    public string ServerAddress => _identity.Address;
    public IReadOnlyDictionary<Lang, Messages> Messages => _messages;

    /// <exception cref="ArgumentException">neither or both of Site and Target are set, or Site is not in the form the app accepts</exception>
    public SkDataRequest(SkDataRequestOptions options)
    {
        _identity = options.Identity;
        _service = new Service(options.Site, options.Target, options.LegacyTargets, nameof(options));
        Ttl = options.Ttl;
        TestMode = options.TestMode;
        _now = options.Now ?? (() => DateTimeOffset.UtcNow.ToUnixTimeMilliseconds());
        _store = options.Store ?? new MemoryDataRequestStore(_now);
        _messages = new Dictionary<Lang, Messages>
        {
            [Lang.En] = options.Messages?.GetValueOrDefault(Lang.En) ?? global::Paymastech.SkLogin.Messages.En,
            [Lang.Ru] = options.Messages?.GetValueOrDefault(Lang.Ru) ?? global::Paymastech.SkLogin.Messages.Ru,
        };
        var geo = options.Geo;
        _describe = options.Describe ?? ((ctx, lang) => Context.Describe(ctx, lang, _messages[lang], geo));
        _onState = options.OnState;
    }

    /// <summary>Owner key from a session token: the token itself never sits in the store.</summary>
    public static string OwnerKey(string sessionToken) => Wire.Base64Url(SHA256.HashData(Encoding.UTF8.GetBytes(sessionToken)));

    /// <summary>meta of data request envelopes: as <see cref="SkLogin.LoginMeta"/>, plus kind and what the step adds
    /// (<paramref name="fields"/>: the set as the app understood it; <paramref name="code"/>: the code from the
    /// challenge in sk-data; <paramref name="challenge"/> is written only above v1; <paramref name="masked"/>:
    /// test mode, the app marks both of its envelopes).</summary>
    public static string RequestMeta(string target, string type, string sid, string kind, IEnumerable<string>? fields = null, string? code = null, int challenge = Context.ChallengeV1, bool masked = false)
    {
        var data = new Dictionary<string, object> { ["target"] = target, ["v"] = SkLogin.Version, ["sid"] = sid, ["kind"] = kind };
        if (fields is not null) data["fields"] = fields.ToArray();
        if (code is not null) data["code"] = code;
        if (challenge > Context.ChallengeV1) data["challenge"] = challenge;
        if (masked) data["masked"] = true;
        return JsonSerializer.Serialize(new Dictionary<string, object> { ["type"] = type, ["data"] = data });
    }

    /// <summary>meta.data.target of an incoming envelope is for this service (Target or one of LegacyTargets).</summary>
    public bool Accepts(string? target) => _service.Accepts(target);

    /// <summary>Step 1: a new request for a record of <paramref name="kind"/> from the session <paramref name="owner"/>;
    /// <paramref name="ctx"/> is the browser that opened it (challenge v2). <paramref name="fields"/> narrows the
    /// request to some keys of the kind dictionary; an empty list is the whole dictionary. <paramref name="items"/>
    /// are the service's lines about this request (what the data is for: the shop, the amount, the order), ready
    /// to show: the app puts them on its consent screen as they are, before the browser context (challenge v2;
    /// a build that asks for v1 shows none). <paramref name="kind"/> may be the service's own type
    /// (<c>shop.example:gift-card</c>, a draft): the request asks back a record the site gave to the vault,
    /// <paramref name="fields"/> are then the key names wanted.</summary>
    /// <exception cref="ArgumentException">unknown kind, or a key outside its dictionary (for the service's own
    /// type: a name that is not a field key)</exception>
    public async Task<DataRequestInit> InitAsync(string kind, string owner, RequestContext? ctx = null, IEnumerable<string>? fields = null, IEnumerable<ContextItem>? items = null, CancellationToken ct = default)
    {
        var asked = fields?.ToList();
        IReadOnlyList<string> set;
        if (Kinds.IsOwnType(kind))
        {
            set = Kinds.OwnTypeFields(asked)
                ?? throw new ArgumentException(
                    $"SkDataRequest: fields of the service's own type must be field keys of the record (latin letters, digits and . - _, at most {SaveLimits.FieldKey} each, at most {SaveLimits.Fields} names)",
                    nameof(fields));
        }
        else
        {
            set = Kinds.RequestFields(kind, asked)
                ?? throw new ArgumentException(
                    $"SkDataRequest: fields must be a list of keys from the {kind} dictionary ({string.Join(", ", Kinds.All[kind])}), got [{string.Join(", ", asked!)}]",
                    nameof(fields));
        }
        var sid = Wire.NewSid();
        var createdAt = _now();
        var expiresAt = createdAt + Wire.Ms(Ttl);
        var entry = new DataPending
        {
            Sid = sid,
            Kind = kind,
            Fields = set.ToList(),
            Owner = owner,
            CreatedAt = createdAt,
            ExpiresAt = expiresAt,
            State = DataRequestState.New,
            Ctx = ctx,
            Items = items?.ToList() is { Count: > 0 } lines ? lines : null,
        };
        await _store.SetAsync(entry, Lifetime(entry), ct: ct);
        // The link names the set only when the site listed keys (an empty list narrows nothing).
        // Commas stay literal, as the protocol writes them: the QR is smaller.
        // mode=test asks the app to mask the values.
        var extra = asked is { Count: > 0 } ? $"&kind={kind}&fields={string.Join(',', set)}" : $"&kind={kind}";
        if (TestMode) extra += "&mode=test";
        var query = _service.Query(sid, ServerAddress, extra);
        return new DataRequestInit(sid, kind, set, $"{RequestUrl}?{query}", $"{RequestSchemeUrl}?{query}", expiresAt, Wire.Ms(Ttl), Wire.Ms(Ttl));
    }

    /// <summary>Steps 2-3: an envelope from the app (request, data or cancel). <paramref name="lang"/>: language of the refusal message.</summary>
    /// <exception cref="LoginException">status, code and message for the JSON error</exception>
    public async Task<DataReply> HandleEnvelopeAsync(string body, Lang lang = Lang.En, CancellationToken ct = default)
    {
        var (sender, content) = Wire.Open(_identity, body);
        var meta = Wire.ParseMeta(content.Meta, _service);
        var kind = Wire.StringOf(meta.Data, "kind");
        // Absent only in sk-data-cancel: the cancel refers to the sid, not to a record type.
        if (meta.Type != "sk-data-cancel" && kind is null)
            throw new LoginException(400, RefusalCode.BadMeta, "envelope meta lacks kind");

        if (meta.Type == "sk-data-cancel")
        {
            // As sk-login-cancel: only the request sender, only while challenged.
            return await ChangeAsync<DataReply>(meta.Sid, entry =>
            {
                if (entry.State != DataRequestState.Challenged || entry.Sender != sender)
                    throw new LoginException(409, RefusalCode.InProgress, "nothing to cancel for this sender");
                entry.State = DataRequestState.Cancelled;
                entry.Code = null;
                return Change<DataReply>.Set(() => new DataReply.Cancelled());
            }, ct);
        }

        if (meta.Type != "sk-data-request" && meta.Type != "sk-data")
            throw new LoginException(400, RefusalCode.BadMeta, $"unexpected envelope type: {meta.Type}");
        var texts = _messages[lang];
        // The app does not show the kind-mismatch text (it has its own "refresh the QR"), but it goes
        // out in the request language like other refusals.
        void SameKind(DataPending entry)
        {
            if (kind != entry.Kind) throw new LoginException(400, RefusalCode.KindMismatch, texts.KindMismatch);
        }
        // The set the app declares in meta (fields) is not checked: the server takes from the values
        // only the keys it issued for the sid and ignores the rest (ParseValues). So an app build that
        // predates fields and sends the whole former dictionary still works.

        if (meta.Type == "sk-data-request")
        {
            return await ChangeAsync<DataReply>(meta.Sid, entry =>
            {
                SameKind(entry);
                if (entry.State != DataRequestState.New)
                    throw new LoginException(409, RefusalCode.InProgress, "this data request is already in progress");
                entry.State = DataRequestState.Challenged;
                entry.Sender = sender;
                entry.Code = Wire.GenerateCode();
                entry.ExpiresAt = _now() + Wire.Ms(Ttl);
                var (plaintext, cv) = Context.ChallengePlaintext(entry.Code, entry.Ctx, lang, meta.Challenge, _describe, entry.Items);
                var challenge = Envelope.Encrypt(_identity, sender, plaintext, RequestMeta(Target, "sk-data-challenge", entry.Sid, entry.Kind, challenge: cv), _now());
                return Change<DataReply>.Set(() => new DataReply.Challenge(challenge));
            }, ct);
        }

        // sk-data
        return await ChangeAsync<DataReply>(meta.Sid, entry =>
        {
            SameKind(entry);
            if (entry.State != DataRequestState.Challenged || entry.Sender != sender)
                throw new LoginException(409, RefusalCode.InProgress, "no challenge is waiting for this sender");
            if (!Wire.CodeMatches(entry.Code, Wire.StringOf(meta.Data, "code") ?? string.Empty))
                return Wire.WrongCode<DataReply>(++entry.CodeAttempts);
            // Malformed data does not burn the code: the app may send it again.
            // A dictionary kind is answered by the values, the service's own type by a packet with the one record.
            Dictionary<string, string> values;
            SaveRecord? record = null;
            if (Kinds.IsKind(entry.Kind))
            {
                values = ParseValues(content.Text, entry.Fields, texts);
            }
            else
            {
                record = SavePacket.Returned(content.Text, entry.Kind, entry.Fields, () => new LoginException(400, RefusalCode.KindMismatch, texts.KindMismatch));
                values = record.Fields.Where(field => field.Key is not null).ToDictionary(field => field.Key!, field => field.Value);
            }
            entry.Code = null;
            entry.State = DataRequestState.Filled;
            entry.Values = values;
            entry.Record = record;
            // The app says so itself: by mode=test in the link or for a demo host it knows.
            // The page learns that the values are not real data.
            entry.Masked = meta.Data.TryGetProperty("masked", out var masked) && masked.ValueKind == JsonValueKind.True;
            entry.FilledAt = _now();
            return Change<DataReply>.Set(() => new DataReply.Filled(sender));
        }, ct);
    }

    /// <summary>Poll from the page. The values are returned once to the request owner and wiped: the request is
    /// deleted under its revision, so of two polls only one gets them. To another session the request looks expired.</summary>
    public async Task<DataRequestPoll> PollAsync(string sid, string owner, CancellationToken ct = default)
    {
        var entry = await _store.GetAsync(sid, ct);
        if (entry is null || entry.Owner != owner || entry.State == DataRequestState.Used) return new DataRequestPoll("expired");
        var open = entry.State is DataRequestState.New or DataRequestState.Challenged;
        if (open && entry.ExpiresAt < _now()) return new DataRequestPoll("expired");
        if (entry.State == DataRequestState.Filled)
        {
            // Nothing changes a filled request but the poll that takes it.
            if (!await _store.DeleteAsync(sid, entry.Rev, ct)) return new DataRequestPoll("expired");
            return new DataRequestPoll("filled", Values: entry.Values!, Sender: entry.Sender!, FilledAt: entry.FilledAt!, Masked: entry.Masked, Record: entry.Record);
        }
        if (entry.State == DataRequestState.Cancelled) return new DataRequestPoll("cancelled");
        return new DataRequestPoll(StateName(entry.State), ExpiresInMs: entry.ExpiresAt - _now());
    }

    /// <summary>The state as the poll and <see cref="DataStateEvent"/> name it.</summary>
    public static string StateName(DataRequestState state) => state switch
    {
        DataRequestState.New => "new",
        DataRequestState.Challenged => "challenged",
        DataRequestState.Filled => "filled",
        DataRequestState.Cancelled => "cancelled",
        _ => "used",
    };

    /// <summary>One change of a live request, see <see cref="Wire.ChangeAsync"/>; a new state is reported to OnState.</summary>
    private Task<T> ChangeAsync<T>(string sid, Func<DataPending, Change<T>> step, CancellationToken ct)
    {
        var before = DataRequestState.New;
        return Wire.ChangeAsync(
            _store,
            () => LiveAsync(sid, ct),
            Lifetime,
            entry =>
            {
                before = entry.State;
                return Task.FromResult(step(entry));
            },
            entry => entry.State == before ? Task.CompletedTask : Wire.ReportAsync(_onState, new DataStateEvent(sid, StateName(entry.State), entry.Owner)),
            ct);
    }

    private async Task<DataPending> LiveAsync(string sid, CancellationToken ct)
    {
        var entry = await _store.GetAsync(sid, ct);
        if (entry is null || entry.ExpiresAt < _now() || entry.State == DataRequestState.Used)
            throw new LoginException(404, RefusalCode.SidExpired, "data request expired, refresh the QR code");
        return entry;
    }

    /// <summary>A settled request waits for the page one more TTL; the values go with it.</summary>
    private TimeSpan Lifetime(DataPending entry) => TimeSpan.FromMilliseconds(Math.Max(0, entry.ExpiresAt + Wire.Ms(Ttl) - _now()));

    /// <summary>Step 3 text: a JSON object with string values. Only the keys of the request set are taken;
    /// any other key is ignored, whatever its value (an older app build sends the whole record, the card
    /// with its CVV). Another shape is kind-mismatch; the content never reaches the error text.</summary>
    private static Dictionary<string, string> ParseValues(string text, IReadOnlyCollection<string> fields, Messages texts)
    {
        LoginException Mismatch() => new(400, RefusalCode.KindMismatch, texts.KindMismatch);
        JsonDocument doc;
        try
        {
            doc = JsonDocument.Parse(text);
        }
        catch (JsonException)
        {
            throw Mismatch();
        }
        using (doc)
        {
            if (doc.RootElement.ValueKind != JsonValueKind.Object) throw Mismatch();
            var values = new Dictionary<string, string>();
            foreach (var property in doc.RootElement.EnumerateObject())
            {
                if (!fields.Contains(property.Name)) continue;
                if (property.Value.ValueKind != JsonValueKind.String) throw Mismatch();
                values[property.Name] = property.Value.GetString()!;
            }
            return values;
        }
    }
}

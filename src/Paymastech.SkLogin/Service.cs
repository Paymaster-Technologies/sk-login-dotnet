using System.Security.Cryptography;
using System.Text;
using System.Text.Json;
using Paymastech.SkLogin.Crypto;

namespace Paymastech.SkLogin;

/// <summary>
/// Who the service is, shared by sign-in (§ 4.5), data requests (§ 4.6) and saving to the vault (§ 4.8): a site
/// (site=&lt;site&gt;&amp;address=&lt;sk1…&gt; in the QR; the app derives the endpoints
/// https://&lt;site&gt;/sk/login and https://&lt;site&gt;/sk/request and names the service by it)
/// or an embedded target (target=&lt;id&gt;). The same id goes to meta.data.target of every
/// envelope and is checked against the incoming ones.
/// </summary>
internal sealed class Service
{
    private readonly HashSet<string> _accepted;

    /// <summary>Site or the embedded id: what every envelope's meta.data.target must carry.</summary>
    public string Id { get; }
    public string? Site { get; }

    /// <exception cref="ArgumentException">neither or both of site and target are set, or site is not in the form the app accepts</exception>
    public Service(string? site, string? target, IReadOnlyCollection<string>? legacyTargets, string paramName)
    {
        var givenSite = site?.Trim();
        var id = target?.Trim();
        if (string.IsNullOrEmpty(givenSite) == string.IsNullOrEmpty(id))
            throw new ArgumentException("SkLogin: set exactly one of Site (the host, optionally with a path) or Target (an embedded id)", paramName);
        if (!string.IsNullOrEmpty(givenSite))
        {
            Site = SkLogin.NormalizeSite(givenSite)
                ?? throw new ArgumentException(
                    $"SkLogin: Site must be a bare ASCII host, optionally followed by a path such as /my_application (no scheme, port, query or trailing slash; IDN in punycode), got \"{site}\"",
                    paramName);
        }
        Id = Site ?? id!;
        _accepted = new HashSet<string>(legacyTargets ?? Array.Empty<string>()) { Id };
    }

    /// <summary>meta.data.target of an incoming envelope is for this service.</summary>
    public bool Accepts(string? target) => target is not null && _accepted.Contains(target);

    /// <summary>The QR payload query: v, sid, the service, then flow-specific params (<paramref name="extra"/>,
    /// already in query form). The site goes as is: its form needs no escaping and the QR stays smaller.</summary>
    public string Query(string sid, string address, string extra = "")
    {
        var head = $"v={SkLogin.Version}&sid={Uri.EscapeDataString(sid)}";
        var service = Site is null
            ? $"&target={Uri.EscapeDataString(Id)}"
            : $"&site={Site}&address={Uri.EscapeDataString(address)}";
        return head + service + extra;
    }
}

/// <summary>The part of an envelope's meta every step carries; <see cref="Data"/> holds what a flow adds.</summary>
internal readonly record struct MetaHead(string Type, string Sid, int Challenge, JsonElement Data);

/// <summary>What sign-in and data requests do the same way: open an envelope, read meta, issue and check the code.</summary>
internal static class Wire
{
    public static long Ms(TimeSpan span) => (long)span.TotalMilliseconds;

    public static string NewSid() => Base64Url(RandomNumberGenerator.GetBytes(24));

    public static string Base64Url(byte[] bytes) => Convert.ToBase64String(bytes).TrimEnd('=').Replace('+', '-').Replace('/', '_');

    /// <summary>Decrypts an envelope from the app. After a successful decryption the address from the header is
    /// authenticated: the slot KEK includes an ECDH with the sender's static key.</summary>
    /// <exception cref="LoginException">400 bad-envelope</exception>
    public static (string Sender, EnvelopeContent Content) Open(IdentityKeys identity, string body)
    {
        string armored;
        try
        {
            armored = Envelope.ExtractArmor(body);
        }
        catch (FormatException)
        {
            throw new LoginException(400, RefusalCode.BadEnvelope, "body is not a Secret Keeper envelope");
        }
        EnvelopeContent content;
        try
        {
            content = Envelope.Decrypt(identity.X25519Private, armored);
        }
        catch (FormatException)
        {
            throw new LoginException(400, RefusalCode.BadEnvelope, "envelope is not addressed to this server or is damaged");
        }
        return (Envelope.SenderAddress(armored), content);
    }

    /// <summary>type, sid and the challenge version of an envelope meant for <paramref name="service"/> and this protocol version.</summary>
    /// <exception cref="LoginException">400 bad-meta</exception>
    public static MetaHead ParseMeta(string? raw, Service service)
    {
        if (string.IsNullOrEmpty(raw)) throw new LoginException(400, RefusalCode.BadMeta, "envelope has no meta");
        JsonDocument doc;
        try
        {
            doc = JsonDocument.Parse(raw);
        }
        catch (JsonException)
        {
            throw new LoginException(400, RefusalCode.BadMeta, "envelope meta is not JSON");
        }
        using (doc)
        {
            var root = doc.RootElement;
            if (root.ValueKind != JsonValueKind.Object
                || !root.TryGetProperty("type", out var type) || type.ValueKind != JsonValueKind.String
                || !root.TryGetProperty("data", out var data) || data.ValueKind != JsonValueKind.Object
                || !data.TryGetProperty("sid", out var sid) || sid.ValueKind != JsonValueKind.String)
                throw new LoginException(400, RefusalCode.BadMeta, "envelope meta lacks type or sid");
            var targetOk = data.TryGetProperty("target", out var target) && target.ValueKind == JsonValueKind.String && service.Accepts(target.GetString());
            var versionOk = data.TryGetProperty("v", out var v) && NumberOf(v) == SkLogin.Version;
            if (!targetOk || !versionOk)
                throw new LoginException(400, RefusalCode.BadMeta, "envelope is meant for another service or protocol version");
            var challenge = data.TryGetProperty("challenge", out var c) ? Context.ChallengeVersion(c) : Context.ChallengeV1;
            return new MetaHead(type.GetString()!, sid.GetString()!, challenge, data.Clone());
        }
    }

    /// <summary>A string member of meta.data, null when absent or of another type.</summary>
    public static string? StringOf(JsonElement data, string name) =>
        data.TryGetProperty(name, out var value) && value.ValueKind == JsonValueKind.String ? value.GetString() : null;

    private static int? NumberOf(JsonElement e) => e.ValueKind switch
    {
        JsonValueKind.Number when e.TryGetInt32(out var n) => n,
        JsonValueKind.String when int.TryParse(e.GetString(), out var s) => s,
        _ => null,
    };

    public static string GenerateCode()
    {
        var sb = new StringBuilder(SkLogin.CodeLength);
        for (var i = 0; i < SkLogin.CodeLength; i++) sb.Append((char)('0' + RandomNumberGenerator.GetInt32(10)));
        return sb.ToString();
    }

    public static bool CodeMatches(string? expected, string given)
    {
        var want = Encoding.UTF8.GetBytes(expected ?? string.Empty);
        var got = Encoding.UTF8.GetBytes(given.Trim());
        return got.Length == want.Length && CryptographicOperations.FixedTimeEquals(got, want);
    }

    /// <summary>A wrong code: the request survives with one more attempt on it (400) or is dropped when the
    /// attempts ran out (410). Written under the revision, so parallel misses are all counted.</summary>
    /// <param name="attempts">Wrong codes so far, this one included.</param>
    public static Change<T> WrongCode<T>(int attempts) =>
        attempts >= SkLogin.MaxCodeAttempts
            ? Change<T>.Drop(() => throw new LoginException(410, RefusalCode.CodeInvalid, "too many wrong codes, request a new QR"))
            : Change<T>.Set(() => throw new LoginException(400, RefusalCode.CodeInvalid, "wrong code"));

    /// <summary>
    /// One change of a stored request: read (<paramref name="load"/> throws when the request is gone), let
    /// <paramref name="step"/> check the state and change the entry, write under the revision that was read. When
    /// another request got to the entry first, the whole thing runs again on the fresh entry, and the step then
    /// sees the new state (and usually refuses). <paramref name="saved"/> is called after a set that went through.
    /// </summary>
    public static async Task<T> ChangeAsync<TEntry, T>(
        ISidStore<TEntry> store,
        Func<Task<TEntry>> load,
        Func<TEntry, TimeSpan> lifetime,
        Func<TEntry, Task<Change<T>>> step,
        Func<TEntry, Task> saved,
        CancellationToken ct) where TEntry : class, ISidEntry
    {
        while (true)
        {
            var entry = await load();
            var read = entry.Rev;
            var change = await step(entry);
            if (change.Skip) return change.Done();
            entry.Rev = read + 1;
            if (change.Delete)
            {
                if (await store.DeleteAsync(entry.Sid, read, ct)) return change.Done();
            }
            else if (await store.SetAsync(entry, lifetime(entry), read, ct))
            {
                await saved(entry);
                return change.Done();
            }
        }
    }

    /// <summary>Tell the service that a request changed its state. A failing hook must not fail the app's
    /// request: the page still learns the state by polling.</summary>
    public static async Task ReportAsync<TEvent>(Func<TEvent, Task>? hook, TEvent change)
    {
        if (hook is null) return;
        try
        {
            await hook(change);
        }
        catch (Exception)
        {
            // The hook's own trouble (a bus that is down): log it inside the hook.
        }
    }
}

/// <summary>What a step does with the entry it changed: write it back or drop it; <see cref="Done"/> gives the
/// answer (or throws the refusal) once that went through. <see cref="Skip"/>: the step changed nothing and
/// there is nothing to write.</summary>
internal readonly record struct Change<T>(bool Delete, Func<T> Done, bool Skip = false)
{
    public static Change<T> Set(Func<T> done) => new(false, done);
    public static Change<T> Drop(Func<T> done) => new(true, done);
    public static Change<T> Keep(Func<T> done) => new(false, done, true);
}

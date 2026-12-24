using System.Text;
using System.Text.Json;
using System.Text.Json.Serialization;
using System.Text.RegularExpressions;
using Paymastech.SkLogin.Crypto;

namespace Paymastech.SkLogin;

/// <summary>How the app shows a field: plain text, a masked secret, or a block of several lines.
/// No kind means text; a kind the app does not know is shown as a secret.</summary>
public static class SaveFieldKind
{
    public const string Text = "text";
    public const string Secret = "secret";
    public const string Multiline = "multiline";
}

/// <summary>A field of a record handed to the vault.</summary>
public sealed class SaveField
{
    /// <summary>Name of the field for a program: latin letters, digits, . - _; unique in the record. For a known
    /// type it selects the dictionary field (password, secret); any other field becomes a custom one.</summary>
    public string? Key { get; init; }
    /// <summary>Caption for the person, in the language of the page.</summary>
    public required string Name { get; init; }
    public required string Value { get; init; }
    /// <summary>One of <see cref="SaveFieldKind"/>; null is text.</summary>
    public string? Type { get; init; }
    /// <summary>An open value the person takes out of the record to paste elsewhere (a card number, a user
    /// name): the app puts a copy icon at such a field, as it does at a secret. A hint for display only: any
    /// value can be copied, a secret does not need the mark, and the mark does not come back with the record on
    /// a data request. Written to the packet only when true.</summary>
    [JsonIgnore(Condition = JsonIgnoreCondition.WhenWritingDefault)]
    public bool Copy { get; init; }
}

/// <summary>A record the service hands to the person for the vault (protocol § 4.8).</summary>
public sealed class SaveRecord
{
    /// <summary>A known type (login-password, totp, text-note, links): the app stores a record of its own kind.
    /// Or the service's own type &lt;host&gt;:&lt;name&gt; (shop.example:gift-card): the app stores it in the
    /// general form and shows it by the captions.</summary>
    public required string Type { get; init; }
    /// <summary>The type for the person ("Gift card"), in the language of the page.</summary>
    public required string TypeName { get; init; }
    /// <summary>Record name; without it the record is named <see cref="TypeName"/>.</summary>
    public string? Title { get; init; }
    /// <summary>What the record is and how to use it, for the person.</summary>
    public string? Description { get; init; }
    public required IReadOnlyList<SaveField> Fields { get; init; }
}

/// <summary>Packet limits. String lengths are in UTF-16 code units, the packet size is in UTF-8 bytes.</summary>
public static class SaveLimits
{
    public const int Records = 20;
    public const int Fields = 30;
    public const int Type = 100;
    public const int Title = 100;
    public const int TypeName = 100;
    public const int FieldKey = 60;
    public const int FieldName = 60;
    public const int Description = 500;
    public const int Value = 4000;
    public const int PacketBytes = 64 * 1024;
}

/// <summary>Why a packet was refused: the codes of the protocol vectors.</summary>
public static class SavePacketCode
{
    /// <summary>v is not <see cref="SavePacket.Version"/>: a packet of a newer format.</summary>
    public const string BadVersion = "bad-version";
    /// <summary>Not JSON of the right shape, a limit exceeded, a condition of a known type not met.</summary>
    public const string BadPacket = "bad-packet";
    /// <summary>The site of a password is neither the sending site nor its subdomain.</summary>
    public const string ForeignSite = "foreign-site";
}

/// <summary>A packet the app would refuse; the message says what is wrong, for the developer of the service.</summary>
public sealed class SavePacketException : Exception
{
    /// <summary>One of <see cref="SavePacketCode"/>.</summary>
    public string Code { get; }

    public SavePacketException(string code, string message) : base($"sk-login: save packet refused ({code}): {message}")
    {
        Code = code;
    }
}

/// <summary>
/// The packet of records of a save exchange (protocol § 4.8): the text of the sk-save envelope. The check
/// follows the rules of the app: the shape, the limits and the conditions of the known types; the app refuses
/// a packet that breaks any of them as a whole. The same vectors check this class and the app
/// (secret_keeper: tools/test_vectors, section save).
/// </summary>
public static class SavePacket
{
    /// <summary>Packet format version.</summary>
    public const int Version = 1;

    private static readonly Dictionary<string, string[]> Dictionaries = new()
    {
        ["login-password"] = new[] { "site", "login", "password" },
        ["totp"] = new[] { "secret", "issuer", "account", "algorithm", "digits", "period" },
        ["text-note"] = new[] { "text" },
        ["links"] = new[] { "items" },
    };

    /// <summary>The types the app stores as records of its own kind.</summary>
    public static IReadOnlyList<string> KnownTypes { get; } = Array.AsReadOnly(Dictionaries.Keys.ToArray());

    // The rules are regular expressions of the app (Dart) and of the Node library (JavaScript). The same
    // pattern text reads differently in .NET, so nothing is left to the defaults here: the whitespace class
    // is spelled out (\s of .NET has U+0085 and lacks U+FEFF), the end of the text is \z ($ of .NET also
    // matches before a final line feed), and letters are listed in both cases instead of IgnoreCase (which
    // in .NET makes "k" match the Kelvin sign).
    private const string SpaceSet = @"\t\n\v\f\r \u00a0\u1680\u2000-\u200a\u2028\u2029\u202f\u205f\u3000\ufeff";
    private const string Space = "[" + SpaceSet + "]";
    private const string NotSpace = "[^" + SpaceSet + "]";
    private const string Http = "[Hh][Tt][Tt][Pp][Ss]?://";
    private const string Label = "[A-Za-z0-9](?:[A-Za-z0-9-]*[A-Za-z0-9])?";

    private static readonly Regex SpaceRun = new(Space + "+");
    private static readonly Regex EdgeSpace = new($@"^{Space}+|{Space}+\z");
    private static readonly Regex SpaceOrTotpFiller = new("[" + SpaceSet + "=-]");
    private static readonly Regex TypeRe = new(@"^[a-z0-9][a-z0-9._:-]*\z");
    private static readonly Regex KeyRe = new(@"^[A-Za-z0-9._-]+\z");
    // The site of a password: an optional http(s) scheme, a host of latin letters, digits, hyphens and dots,
    // an optional port and path. A regular expression and not a URL parser on purpose: the app, this library
    // and the browser that later opens the address must read the same host
    // (https://evil.example\@shop.example goes to evil.example in a browser).
    private static readonly Regex PasswordSiteRe = new($@"^(?:{Http})?({Label}(?:\.{Label})*)(?::[0-9]{{1,5}})?(?:[/?#]{NotSpace}*)?\z");
    private static readonly Regex TotpSecretRe = new(@"^[A-Za-z2-7]+\z");
    private static readonly Regex TotpDigitsRe = new(@"^[678]\z");
    private static readonly Regex TotpPeriodRe = new(@"^[1-9][0-9]{0,3}\z");
    // A line of a link list: "- [title](url)" or a bare "- url"; the marker is optional (the list format of
    // the vault record, protocol § 6.1).
    private static readonly Regex LinkLineRe = new($@"^{Space}*(?:[-*+]{Space}+)?\[([^\]]*)\]\({Space}*({NotSpace}+?){Space}*\){Space}*\z");
    private static readonly Regex BareLineRe = new($@"^{Space}*(?:[-*+]{Space}+)?({NotSpace}+){Space}*\z");
    private static readonly Regex HttpUrlRe = new($"^{Http}[^{SpaceSet}/?#]+");

    private static readonly JsonSerializerOptions PacketJson = new(JsonSerializerDefaults.Web)
    {
        Encoder = System.Text.Encodings.Web.JavaScriptEncoder.UnsafeRelaxedJsonEscaping,
        DefaultIgnoreCondition = JsonIgnoreCondition.WhenWritingNull,
    };

    /// <summary>The packet text for <paramref name="records"/>, checked for <paramref name="site"/> (the site of
    /// the service, the sender).</summary>
    /// <exception cref="SavePacketException">the app would refuse the packet</exception>
    public static string Text(IEnumerable<SaveRecord> records, string site)
    {
        var text = RawPairs(JsonSerializer.Serialize(new { v = Version, records }, PacketJson));
        Check(text, site);
        return text;
    }

    /// <summary>The serializer writes a character outside the basic plane (an emoji in a title) as two
    /// \uXXXX escapes, twelve bytes for four: the packet limit is in bytes, so they go as the characters
    /// themselves, the way the app and the Node library write them. Escapes are read left to right, so an
    /// escaped backslash before the letter u is not taken for one.</summary>
    private static string RawPairs(string json)
    {
        if (!json.Contains("\\uD", StringComparison.Ordinal)) return json;
        var text = new StringBuilder(json.Length);
        for (var i = 0; i < json.Length; i++)
        {
            if (json[i] != '\\')
            {
                text.Append(json[i]);
                continue;
            }
            if (Escaped(json, i) is { } high && char.IsHighSurrogate(high) && Escaped(json, i + 6) is { } low && char.IsLowSurrogate(low))
            {
                text.Append(high).Append(low);
                i += 11;
                continue;
            }
            text.Append(json[i]).Append(json[++i]);
        }
        return text.ToString();
    }

    /// <summary>The character of a \uXXXX escape that starts at <paramref name="at"/>, if there is one.</summary>
    private static char? Escaped(string json, int at) =>
        at + 6 <= json.Length && json[at] == '\\' && json[at + 1] == 'u'
        && ushort.TryParse(json.AsSpan(at + 2, 4), System.Globalization.NumberStyles.AllowHexSpecifier, System.Globalization.CultureInfo.InvariantCulture, out var unit)
            ? (char)unit
            : null;

    /// <summary>Checks the packet JSON <paramref name="text"/> sent by <paramref name="site"/> by the rules of the app.</summary>
    /// <exception cref="SavePacketException">the app would refuse the packet</exception>
    public static void Check(string text, string site)
    {
        if (Encoding.UTF8.GetByteCount(text) > SaveLimits.PacketBytes) throw Bad($"the packet is larger than {SaveLimits.PacketBytes} bytes");
        JsonDocument doc;
        try
        {
            // The app reads a packet of any nesting (it looks at the members it knows and skips the rest),
            // so the reader's own depth limit must not refuse one: no packet nests deeper than its bytes.
            doc = JsonDocument.Parse(text, new JsonDocumentOptions { MaxDepth = SaveLimits.PacketBytes });
        }
        catch (Exception e) when (e is JsonException or ArgumentException)
        {
            throw Bad("the packet is not JSON");
        }
        using (doc)
        {
            try
            {
                CheckRoot(doc.RootElement, site);
            }
            catch (InvalidOperationException)
            {
                // A \uD800 escape without its pair: the app would take such a string as it is, .NET cannot
                // hold it. Refusing is the safe side: the service learns it before the person scans.
                throw Bad("a string of the packet is not valid UTF-16");
            }
        }
    }

    private static void CheckRoot(JsonElement root, string site)
    {
        if (root.ValueKind != JsonValueKind.Object) throw Bad("the packet is not an object");
        // Any JSON number equal to 1 (1.0, 1e0), as the app compares it.
        if (!(Member(root, "v") is { ValueKind: JsonValueKind.Number } v && v.GetDouble() == Version))
            throw new SavePacketException(SavePacketCode.BadVersion, $"v must be {Version}");
        if (!(Member(root, "records") is { ValueKind: JsonValueKind.Array } records) || records.GetArrayLength() is 0 or > SaveLimits.Records)
            throw Bad($"records must be a list of 1 to {SaveLimits.Records} records");
        var i = 0;
        foreach (var record in records.EnumerateArray()) CheckRecord(record, site, $"records[{i++}]");
    }

    /// <summary>The service's own type (protocol § 4.8): a type name of the packet with a colon in it,
    /// <c>&lt;host&gt;:&lt;name&gt;</c>. A data request may name it as its kind to ask such a record back (§ 4.6).</summary>
    public static bool IsOwnType(string? value) =>
        value is not null && value.Contains(':') && value.Length <= SaveLimits.Type && TypeRe.IsMatch(value);

    /// <summary>A field name for a program (<see cref="SaveField.Key"/>) by the rules of the packet.</summary>
    public static bool IsFieldKey(string? value) =>
        value is not null && value.Length <= SaveLimits.FieldKey && KeyRe.IsMatch(value);

    /// <summary>
    /// The record the app sent back in reply to a data request for the service's own type (protocol § 4.6):
    /// <paramref name="text"/> is a packet with exactly one record of the type <paramref name="kind"/>, by the
    /// shape rules of the packet. Of its fields only those named in <paramref name="keys"/> are kept (an empty
    /// set keeps the whole record, the fields without a key included). Anything else, and a record left
    /// without fields, throws what <paramref name="bad"/> makes: the content never reaches the message.
    /// </summary>
    internal static SaveRecord Returned(string text, string kind, IReadOnlyCollection<string> keys, Func<Exception> bad)
    {
        if (Encoding.UTF8.GetByteCount(text) > SaveLimits.PacketBytes) throw bad();
        JsonDocument doc;
        try
        {
            doc = JsonDocument.Parse(text, new JsonDocumentOptions { MaxDepth = SaveLimits.PacketBytes });
        }
        catch (Exception e) when (e is JsonException or ArgumentException)
        {
            throw bad();
        }
        using (doc)
        {
            try
            {
                var root = doc.RootElement;
                if (root.ValueKind != JsonValueKind.Object) throw bad();
                if (!(Member(root, "v") is { ValueKind: JsonValueKind.Number } v && v.GetDouble() == Version)) throw bad();
                if (!(Member(root, "records") is { ValueKind: JsonValueKind.Array } records) || records.GetArrayLength() != 1) throw bad();
                var raw = records[0];
                var (type, _) = CheckRecordShape(raw, "record");
                if (type != kind) throw bad();
                var fields = new List<SaveField>();
                foreach (var field in raw.GetProperty("fields").EnumerateArray())
                {
                    var key = StringMember(field, "key");
                    if (keys.Count > 0 && !(key is not null && keys.Contains(key))) continue;
                    fields.Add(new SaveField { Key = key, Name = field.GetProperty("name").GetString()!, Value = field.GetProperty("value").GetString()!, Type = StringMember(field, "type") });
                }
                if (fields.Count == 0) throw bad();
                var description = StringMember(raw, "description");
                return new SaveRecord
                {
                    Type = type,
                    TypeName = raw.GetProperty("typeName").GetString()!,
                    Title = StringMember(raw, "title"),
                    Description = string.IsNullOrEmpty(description) ? null : description,
                    Fields = fields,
                };
            }
            catch (Exception e) when (e is SavePacketException or InvalidOperationException)
            {
                // The shape rules of the packet, or a string .NET cannot hold (a lone surrogate).
                throw bad();
            }
        }
    }

    private static void CheckRecord(JsonElement raw, string site, string at)
    {
        var (type, fields) = CheckRecordShape(raw, at);
        if (!Dictionaries.TryGetValue(type, out var dictionary)) return;
        var values = new Dictionary<string, string>(StringComparer.Ordinal);
        var custom = 0;
        foreach (var (key, value) in fields)
        {
            if (key is not null && dictionary.Contains(key)) values[key] = value;
            else custom += 1;
        }
        switch (type)
        {
            case "login-password":
                CheckPassword(values, site, at);
                return;
            case "totp":
                CheckTotp(values, at);
                return;
            case "text-note":
                if (!values.ContainsKey("text") || custom > 0) throw Bad($"{at}: a text-note has exactly one field, key \"text\"");
                return;
            case "links":
                if (!values.TryGetValue("items", out var items) || custom > 0) throw Bad($"{at}: links has exactly one field, key \"items\"");
                CheckLinks(items, at);
                return;
        }
    }

    /// <summary>The shape of a record and its limits, without the conditions of the known types: what a
    /// record of the service's own type must satisfy, on the way to the vault and on the way back.</summary>
    private static (string Type, List<(string? Key, string Value)> Fields) CheckRecordShape(JsonElement raw, string at)
    {
        if (raw.ValueKind != JsonValueKind.Object) throw Bad($"{at} is not an object");
        var type = StringMember(raw, "type");
        if (type is null || type.Length > SaveLimits.Type || !TypeRe.IsMatch(type))
            throw Bad($"{at}.type must be lower-case latin letters, digits and . - _ : (at most {SaveLimits.Type}), starting with a letter or a digit");
        if (Line(Member(raw, "typeName"), SaveLimits.TypeName, $"{at}.typeName").Length == 0) throw Bad($"{at}.typeName is empty");
        if (Member(raw, "title") is { } title) Line(title, SaveLimits.Title, $"{at}.title");
        if (Member(raw, "description") is { } description && !(description.ValueKind == JsonValueKind.String && description.GetString()!.Length <= SaveLimits.Description))
            throw Bad($"{at}.description must be a string of at most {SaveLimits.Description}");
        if (!(Member(raw, "fields") is { ValueKind: JsonValueKind.Array } rawFields) || rawFields.GetArrayLength() is 0 or > SaveLimits.Fields)
            throw Bad($"{at}.fields must be a list of 1 to {SaveLimits.Fields} fields");
        var fields = new List<(string? Key, string Value)>();
        var keys = new HashSet<string>(StringComparer.Ordinal);
        var i = 0;
        foreach (var field in rawFields.EnumerateArray())
        {
            var item = CheckField(field, $"{at}.fields[{i++}]");
            if (item.Key is not null && !keys.Add(item.Key)) throw Bad($"{at}.fields: the key {item.Key} repeats");
            fields.Add(item);
        }
        return (type, fields);
    }

    private static (string? Key, string Value) CheckField(JsonElement raw, string at)
    {
        if (raw.ValueKind != JsonValueKind.Object) throw Bad($"{at} is not an object");
        string? key = null;
        if (Member(raw, "key") is { } rawKey)
        {
            key = rawKey.ValueKind == JsonValueKind.String ? rawKey.GetString() : null;
            if (key is null || key.Length > SaveLimits.FieldKey || !KeyRe.IsMatch(key))
                throw Bad($"{at}.key must be latin letters, digits and . - _ (at most {SaveLimits.FieldKey})");
        }
        if (Line(Member(raw, "name"), SaveLimits.FieldName, $"{at}.name").Length == 0) throw Bad($"{at}.name is empty");
        var value = StringMember(raw, "value");
        if (string.IsNullOrEmpty(value) || value.Length > SaveLimits.Value)
            throw Bad($"{at}.value must be a non-empty string of at most {SaveLimits.Value}");
        if (Member(raw, "type") is { } kind && kind.ValueKind != JsonValueKind.String) throw Bad($"{at}.type must be a string");
        if (Member(raw, "copy") is { } copy && copy.ValueKind is not (JsonValueKind.True or JsonValueKind.False))
            throw Bad($"{at}.copy must be true or false");
        return (key, value);
    }

    private static void CheckPassword(Dictionary<string, string> values, string site, string at)
    {
        if (!values.ContainsKey("password")) throw Bad($"{at}: a login-password needs the field \"password\"");
        if (!values.TryGetValue("site", out var claimed)) return;
        // The host of the sending site: site without the path, lower-cased.
        var sender = site.Split('/')[0].ToLowerInvariant();
        var match = PasswordSiteRe.Match(claimed);
        var host = match.Success ? match.Groups[1].Value.ToLowerInvariant() : null;
        if (host is null || !(host == sender || host.EndsWith("." + sender, StringComparison.Ordinal)))
            throw new SavePacketException(SavePacketCode.ForeignSite, $"{at}: \"site\" must be {sender} or its subdomain (a host, optionally with http(s)://, a port and a path)");
    }

    private static void CheckTotp(Dictionary<string, string> values, string at)
    {
        if (!values.TryGetValue("secret", out var secret)) throw Bad($"{at}: a totp needs the field \"secret\"");
        // Letters of either case, spaces, hyphens and padding are fine. Upper-casing is left to the ASCII
        // letters: what a general upper-casing does to other letters differs between the platforms.
        if (!TotpSecretRe.IsMatch(SpaceOrTotpFiller.Replace(secret, string.Empty))) throw Bad($"{at}: \"secret\" is not base32");
        var algorithm = Trim(values.GetValueOrDefault("algorithm") ?? string.Empty).Replace("-", string.Empty);
        if (algorithm.Length > 0 && !new[] { "SHA1", "SHA256", "SHA512" }.Contains(AsciiUpper(algorithm)))
            throw Bad($"{at}: \"algorithm\" must be SHA1, SHA256 or SHA512");
        var digits = Trim(values.GetValueOrDefault("digits") ?? string.Empty);
        if (digits.Length > 0 && !TotpDigitsRe.IsMatch(digits)) throw Bad($"{at}: \"digits\" must be 6, 7 or 8");
        var period = Trim(values.GetValueOrDefault("period") ?? string.Empty);
        if (period.Length > 0 && !(TotpPeriodRe.IsMatch(period) && int.Parse(period) <= 3600)) throw Bad($"{at}: \"period\" must be 1 to 3600");
    }

    private static void CheckLinks(string items, string at)
    {
        var count = 0;
        foreach (var raw in items.Split('\n'))
        {
            var link = LinkLineRe.Match(raw);
            var bare = link.Success ? link : BareLineRe.Match(raw);
            if (!bare.Success)
            {
                if (Trim(raw).Length == 0) continue;
                throw Bad($"{at}: every line of \"items\" must be \"- [title](url)\" or \"- url\"");
            }
            var url = bare.Groups[link.Success ? 2 : 1].Value;
            if (!HttpUrlRe.IsMatch(url)) throw Bad($"{at}: every link must start with http:// or https:// and a host");
            count += 1;
        }
        if (count == 0) throw Bad($"{at}: \"items\" holds no links");
    }

    /// <summary>A line for the person: runs of whitespace become one space, the edges are cut.</summary>
    private static string Line(JsonElement? raw, int max, string what)
    {
        if (raw is not { ValueKind: JsonValueKind.String } text) throw Bad($"{what} must be a string");
        var value = SpaceRun.Replace(text.GetString()!, " ");
        if (value.StartsWith(' ')) value = value[1..];
        if (value.EndsWith(' ')) value = value[..^1];
        if (value.Length > max) throw Bad($"{what} is longer than {max}");
        return value;
    }

    /// <summary>The edges cut by the whitespace of the rules (<see cref="SpaceSet"/>), not by string.Trim.</summary>
    private static string Trim(string value) => EdgeSpace.Replace(value, string.Empty);

    private static string AsciiUpper(string value) =>
        string.Create(value.Length, value, (span, source) =>
        {
            for (var i = 0; i < source.Length; i++) span[i] = source[i] is >= 'a' and <= 'z' ? (char)(source[i] - 32) : source[i];
        });

    /// <summary>A member of an object; absent and JSON null are the same nothing, as for the app.
    /// Of a repeated member the last one counts.</summary>
    private static JsonElement? Member(JsonElement obj, string name) =>
        obj.TryGetProperty(name, out var value) && value.ValueKind != JsonValueKind.Null ? value : null;

    private static string? StringMember(JsonElement obj, string name) =>
        obj.TryGetProperty(name, out var value) && value.ValueKind == JsonValueKind.String ? value.GetString() : null;

    private static SavePacketException Bad(string message) => new(SavePacketCode.BadPacket, message);
}

/// <summary>
/// New: waiting for the app. Challenged: the app made the request and got the code. Waiting: the app returned
/// the code, the page must show it and ask the person (only without a bound address). Approved: the person
/// pressed "Hand over", the app's next claim gets the packet. Delivered: the packet went to the app, the person
/// is looking at it. Saved / Cancelled: the outcome from the app. Declined: refused on the page.
/// </summary>
public enum SaveState
{
    New,
    Challenged,
    Waiting,
    Approved,
    Delivered,
    Saved,
    Cancelled,
    Declined,
}

/// <summary>Save request keyed by sid. A flat object, serialized to JSON for an external store. The packet
/// sits in it until it is handed over or the request is refused: never log an entry and keep it no longer
/// than the ttl the store is given.</summary>
public sealed class SavePending : ISidEntry
{
    public required string Sid { get; set; }
    public long Rev { get; set; }
    /// <summary>The page session that opened the request: only it sees and confirms it.</summary>
    public required string Owner { get; set; }
    public long CreatedAt { get; set; }
    public long ExpiresAt { get; set; }
    public SaveState State { get; set; }
    /// <summary>The packet JSON; wiped when it is handed over or the request is refused.</summary>
    public string? Packet { get; set; }
    /// <summary>How many records the packet holds.</summary>
    public int Count { get; set; }
    /// <summary>The only address that may receive the packet; without it the page confirms.</summary>
    public string? Address { get; set; }
    /// <summary>The browser that opened the request (challenge v2).</summary>
    public RequestContext? Ctx { get; set; }
    /// <summary>The service's lines about the request (challenge v2), before the context.</summary>
    public List<ContextItem>? Items { get; set; }
    public string? Sender { get; set; }
    public string? Code { get; set; }
    public int CodeAttempts { get; set; }
    /// <summary>How many records of the packet are in the vault, as the app reported (state Saved).</summary>
    public int? Saved { get; set; }

    internal SavePending Copy() => (SavePending)MemberwiseClone();
}

/// <summary>Store of save requests, see <see cref="ISidStore{TEntry}"/>. Until the packet is handed over an
/// entry holds the records of the service: a shared store must honour the ttl.</summary>
public interface ISaveStore : ISidStore<SavePending>
{
}

/// <summary>In-process memory: expired entries are swept on every access. Hands out and keeps copies, as a shared store does.</summary>
public sealed class MemorySaveStore : ISaveStore
{
    private readonly MemorySidStore<SavePending> _items;

    public MemorySaveStore(Func<long>? now = null)
    {
        _items = new MemorySidStore<SavePending>(entry => entry.Copy(), now);
    }

    public int Count => _items.Count;

    public Task<SavePending?> GetAsync(string sid, CancellationToken ct = default) => Task.FromResult(_items.Get(sid));

    public Task<bool> SetAsync(SavePending entry, TimeSpan ttl, long? expectedRev = null, CancellationToken ct = default) =>
        Task.FromResult(_items.Set(entry, ttl, expectedRev));

    public Task<bool> DeleteAsync(string sid, long? expectedRev = null, CancellationToken ct = default) =>
        Task.FromResult(_items.Delete(sid, expectedRev));
}

public sealed class SkSaveOptions
{
    /// <summary>Server identity: the same one as for sign-in.</summary>
    public required IdentityKeys Identity { get; init; }
    /// <summary>The site, as in <see cref="SkLoginOptions{TUser}.Site"/>: the app posts the envelopes to
    /// https://&lt;site&gt;/sk/save. Exactly one of Site and Target.</summary>
    public string? Site { get; init; }
    /// <summary>An embedded target id instead of a site. Exactly one of Site and Target.</summary>
    public string? Target { get; init; }
    /// <summary>Other meta.data.target values to accept for a while.</summary>
    public IReadOnlyCollection<string>? LegacyTargets { get; init; }
    public ISaveStore? Store { get; init; }
    /// <summary>Request lifetime; restarts with every step of the exchange.</summary>
    public TimeSpan Ttl { get; init; } = SkLogin.DefaultSidTtl;
    /// <summary>A request moved to a new state: the moment to signal the page over your own channel instead of
    /// waiting for its next poll. The event carries neither the packet nor the code: the page polls with its
    /// session. Called after the change is stored; an exception is ignored.</summary>
    public Func<SaveStateEvent, Task>? OnState { get; init; }
    /// <summary>Context lines for challenge v2; by default IP, browser and OS, plus "Location" when Geo is given.</summary>
    public Describe? Describe { get; init; }
    public GeoLookup? Geo { get; init; }
    /// <summary>Per-language message overrides (refusals, context labels).</summary>
    public IReadOnlyDictionary<Lang, Messages>? Messages { get; init; }
    public Func<long>? Now { get; init; }
}

/// <param name="Sid">The request.</param>
/// <param name="State">Its new state, as the poll names it: challenged, waiting, approved, delivered, saved, cancelled, declined.</param>
/// <param name="Owner">The page session that opened the request (the key given to InitAsync), to address the signal.</param>
public sealed record SaveStateEvent(string Sid, string State, string Owner);

/// <param name="Sid">One-time request id.</param>
/// <param name="Count">How many records the packet holds.</param>
/// <param name="Bound">The request is bound to an address: the page shows no code.</param>
/// <param name="PayloadUrl">Link for the QR (another device).</param>
/// <param name="SchemeUrl">sk:// link for a button on the same device.</param>
/// <param name="ExpiresAt">Deadline, Unix ms.</param>
/// <param name="TtlMs">Request lifetime, ms.</param>
/// <param name="ExpiresInMs">Time left by the server clock (equals TtlMs here).</param>
public sealed record SaveInit(string Sid, int Count, bool Bound, string PayloadUrl, string SchemeUrl, long ExpiresAt, long TtlMs, long ExpiresInMs);

public abstract record SaveReply
{
    /// <summary>Reply to sk-save-request: the challenge envelope, to be returned as text/plain.</summary>
    public sealed record Challenge(string Armored) : SaveReply;
    /// <summary>The claim is accepted, the page has not confirmed yet: HTTP 202, empty body.</summary>
    public sealed record Waiting : SaveReply;
    /// <summary>The packet for the app: HTTP 200, the armored envelope as the body.</summary>
    public sealed record Packet(string Armored, string Address) : SaveReply;
    /// <summary>Reply to sk-save-done: <paramref name="Count"/> records of the packet are in the vault.</summary>
    public sealed record Saved(string Address, int Count) : SaveReply;
    /// <summary>Reply to sk-save-cancel.</summary>
    public sealed record Cancelled : SaveReply;
}

/// <summary>State for the page: new, challenged, approved (with <paramref name="ExpiresInMs"/>, time left by the
/// server clock); waiting, also with the <paramref name="Code"/> to show next to the buttons and the
/// <paramref name="Sender"/> that asks; delivered with the sender; saved with the sender and how many records
/// are in the vault; cancelled, declined, expired.</summary>
public sealed record SavePoll(string State, long? ExpiresInMs = null, string? Code = null, string? Sender = null, int? Saved = null);

/// <summary>
/// Saving to the Secret Keeper vault, server side (secret_keeper/docs/protocol.md § 4.8, a draft section).
/// The mirror of a data request: the service hands records to the person (a password it has just issued,
/// recovery codes, a gift card) and the app stores them in the vault. The records travel in an envelope
/// addressed to the app, never in a link.
///
/// 1. A page with a session calls Init(records, owner, ctx, address, items): a one-time sid and the payload
///    https://secretkeeper.net/save?v=1&amp;sid=…&amp;site=&lt;site&gt;&amp;address=&lt;sk1…&gt; (a QR for another
///    device, sk://save?… for the same one); the app derives the endpoint https://&lt;site&gt;/sk/save. The
///    packet is checked right here (<see cref="SavePacket.Check"/>): a packet the app would refuse never
///    gets a sid.
/// 2. The app POSTs an sk-save-request envelope (empty text). The decrypt authenticates the address. The
///    reply is an sk-save-challenge envelope with a one-time code and the browser context, as in sign-in.
/// 3. The app POSTs an sk-save-claim envelope with the code in meta.data.code. Who gets the packet depends
///    on how the request was opened:
///    - bound to an address (the person is signed in through Secret Keeper): any other address is refused
///      at step 2 with access-denied, the right one gets the packet at once;
///    - with a confirmation on the page: the reply is 202 with an empty body, the page shows the same code
///      and the buttons "Hand over" and "Decline" (Approve / Decline); the app repeats the same claim
///      until it gets the packet or a refusal.
///    The packet goes out once, in an sk-save envelope (text is the packet JSON), and is wiped from the
///    store with that reply.
/// 4. The app shows the records and asks the person. The outcome comes in an sk-save-done envelope
///    (meta.data.saved: how many records of the packet are in the vault now) or an sk-save-cancel envelope;
///    the server accepts either only from the address that made the request.
///
/// The packet lives only in the store until it is handed over: never log it and never persist it elsewhere.
/// </summary>
public sealed class SkSave
{
    /// <summary>Secret Keeper dispatcher page for saving: universal link.</summary>
    public const string SaveUrl = "https://secretkeeper.net/save";
    /// <summary>Custom app scheme for the button on the same device.</summary>
    public const string SaveSchemeUrl = "sk://save";

    private static readonly SaveState[] Open = { SaveState.New, SaveState.Challenged, SaveState.Waiting, SaveState.Approved };

    private readonly IdentityKeys _identity;
    private readonly Service _service;
    private readonly ISaveStore _store;
    private readonly Describe _describe;
    private readonly Func<SaveStateEvent, Task>? _onState;
    private readonly Func<long> _now;
    private readonly Dictionary<Lang, Messages> _messages;

    /// <summary>The site or the embedded target id: what meta.data.target carries.</summary>
    public string Target => _service.Id;
    public string? Site => _service.Site;
    public TimeSpan Ttl { get; }
    public string ServerAddress => _identity.Address;
    public IReadOnlyDictionary<Lang, Messages> Messages => _messages;

    /// <exception cref="ArgumentException">neither or both of Site and Target are set, or Site is not in the form the app accepts</exception>
    public SkSave(SkSaveOptions options)
    {
        _identity = options.Identity;
        _service = new Service(options.Site, options.Target, options.LegacyTargets, nameof(options));
        Ttl = options.Ttl;
        _now = options.Now ?? (() => DateTimeOffset.UtcNow.ToUnixTimeMilliseconds());
        _store = options.Store ?? new MemorySaveStore(_now);
        _messages = new Dictionary<Lang, Messages>
        {
            [Lang.En] = options.Messages?.GetValueOrDefault(Lang.En) ?? global::Paymastech.SkLogin.Messages.En,
            [Lang.Ru] = options.Messages?.GetValueOrDefault(Lang.Ru) ?? global::Paymastech.SkLogin.Messages.Ru,
        };
        var geo = options.Geo;
        _describe = options.Describe ?? ((ctx, lang) => Context.Describe(ctx, lang, _messages[lang], geo));
        _onState = options.OnState;
    }

    /// <summary>meta of save envelopes: as <see cref="SkLogin.LoginMeta"/>, plus what the step adds
    /// (<paramref name="code"/>: the code from the challenge in sk-save-claim; <paramref name="challenge"/> is
    /// written only above v1; <paramref name="saved"/>: how many records of the packet are in the vault, in
    /// sk-save-done).</summary>
    public static string SaveMeta(string target, string type, string sid, string? code = null, int challenge = Context.ChallengeV1, int? saved = null)
    {
        var data = new Dictionary<string, object> { ["target"] = target, ["v"] = SkLogin.Version, ["sid"] = sid };
        if (code is not null) data["code"] = code;
        if (challenge > Context.ChallengeV1) data["challenge"] = challenge;
        if (saved is not null) data["saved"] = saved.Value;
        return JsonSerializer.Serialize(new Dictionary<string, object> { ["type"] = type, ["data"] = data });
    }

    /// <summary>meta.data.target of an incoming envelope is for this service (Target or one of LegacyTargets).</summary>
    public bool Accepts(string? target) => _service.Accepts(target);

    /// <summary>Step 1: a new request to hand <paramref name="records"/> to the person of the session
    /// <paramref name="owner"/>; <paramref name="ctx"/> is the browser that opened it (challenge v2).
    /// <paramref name="address"/> binds the request to a Secret Keeper profile: only it gets the packet, and it
    /// gets it without a confirmation on the page; use the address the person signed in with. Without it the
    /// page must show the code and ask ("Hand over" / "Decline"): whoever scans the QR first makes the request,
    /// so the person has to compare the code. <paramref name="items"/> are the service's lines about the
    /// request, ready to show: the app puts them on its screen as they are, before the browser context.</summary>
    /// <exception cref="SavePacketException">the app would refuse the packet; the message says what is wrong with it</exception>
    public async Task<SaveInit> InitAsync(IEnumerable<SaveRecord> records, string owner, RequestContext? ctx = null, string? address = null, IEnumerable<ContextItem>? items = null, CancellationToken ct = default)
    {
        var list = records.ToList();
        var packet = SavePacket.Text(list, Target);
        var sid = Wire.NewSid();
        var createdAt = _now();
        var expiresAt = createdAt + Wire.Ms(Ttl);
        var bound = !string.IsNullOrEmpty(address);
        var entry = new SavePending
        {
            Sid = sid,
            Owner = owner,
            CreatedAt = createdAt,
            ExpiresAt = expiresAt,
            State = SaveState.New,
            Packet = packet,
            Count = list.Count,
            Address = bound ? address : null,
            Ctx = ctx,
            Items = items?.ToList() is { Count: > 0 } lines ? lines : null,
        };
        await _store.SetAsync(entry, Lifetime(entry), ct: ct);
        var query = _service.Query(sid, ServerAddress);
        return new SaveInit(sid, list.Count, bound, $"{SaveUrl}?{query}", $"{SaveSchemeUrl}?{query}", expiresAt, Wire.Ms(Ttl), Wire.Ms(Ttl));
    }

    /// <summary>Steps 2-4: an envelope from the app (request, claim, done or cancel). <paramref name="lang"/>: language of the refusal message.</summary>
    /// <exception cref="LoginException">status, code and message for the JSON error</exception>
    public async Task<SaveReply> HandleEnvelopeAsync(string body, Lang lang = Lang.En, CancellationToken ct = default)
    {
        var (sender, content) = Wire.Open(_identity, body);
        var meta = Wire.ParseMeta(content.Meta, _service);
        var texts = _messages[lang];
        void OwnRequest(SavePending entry, params SaveState[] states)
        {
            if (!states.Contains(entry.State) || entry.Sender != sender)
                throw new LoginException(409, RefusalCode.InProgress, "no such step is waiting for this sender");
        }

        switch (meta.Type)
        {
            case "sk-save-request":
                return await ChangeAsync<SaveReply>(meta.Sid, entry =>
                {
                    if (entry.State != SaveState.New)
                        throw new LoginException(409, RefusalCode.InProgress, "this save request is already in progress");
                    // A bound request: a stranger's scan does not take it, the right app can still come.
                    if (entry.Address is not null && entry.Address != sender)
                        throw new LoginException(403, RefusalCode.AccessDenied, texts.SaveOtherProfile);
                    entry.State = SaveState.Challenged;
                    entry.Sender = sender;
                    entry.Code = Wire.GenerateCode();
                    Restart(entry);
                    var (plaintext, cv) = Context.ChallengePlaintext(entry.Code, entry.Ctx, lang, meta.Challenge, _describe, entry.Items);
                    var challenge = Envelope.Encrypt(_identity, sender, plaintext, SaveMeta(Target, "sk-save-challenge", entry.Sid, challenge: cv), _now());
                    return Change<SaveReply>.Set(() => new SaveReply.Challenge(challenge));
                }, ct);

            case "sk-save-claim":
                return await ChangeAsync<SaveReply>(meta.Sid, entry =>
                {
                    if (entry.State == SaveState.Declined && entry.Sender == sender)
                        throw new LoginException(403, RefusalCode.Declined, texts.SaveDeclined);
                    OwnRequest(entry, SaveState.Challenged, SaveState.Waiting, SaveState.Approved);
                    // The code is checked on every claim: the repeats carry it too.
                    if (!Wire.CodeMatches(entry.Code, Wire.StringOf(meta.Data, "code") ?? string.Empty))
                        return Wire.WrongCode<SaveReply>(++entry.CodeAttempts);
                    if (entry.Address is null && entry.State != SaveState.Approved)
                    {
                        // Nothing to write on a repeat: the page has not answered yet.
                        if (entry.State == SaveState.Waiting) return Change<SaveReply>.Keep(() => new SaveReply.Waiting());
                        entry.State = SaveState.Waiting;
                        Restart(entry);
                        return Change<SaveReply>.Set(() => new SaveReply.Waiting());
                    }
                    var packet = Envelope.Encrypt(_identity, sender, entry.Packet!, SaveMeta(Target, "sk-save", entry.Sid), _now());
                    entry.State = SaveState.Delivered;
                    entry.Packet = null;
                    entry.Code = null;
                    Restart(entry);
                    return Change<SaveReply>.Set(() => new SaveReply.Packet(packet, sender));
                }, ct);

            case "sk-save-done":
                return await ChangeAsync<SaveReply>(meta.Sid, entry =>
                {
                    OwnRequest(entry, SaveState.Delivered);
                    var saved = SavedOf(meta.Data) ?? entry.Count;
                    entry.State = SaveState.Saved;
                    entry.Saved = saved;
                    return Change<SaveReply>.Set(() => new SaveReply.Saved(sender, saved));
                }, ct);

            case "sk-save-cancel":
                return await ChangeAsync<SaveReply>(meta.Sid, entry =>
                {
                    OwnRequest(entry, SaveState.Challenged, SaveState.Waiting, SaveState.Approved, SaveState.Delivered);
                    entry.State = SaveState.Cancelled;
                    entry.Packet = null;
                    entry.Code = null;
                    return Change<SaveReply>.Set(() => new SaveReply.Cancelled());
                }, ct);

            default:
                throw new LoginException(400, RefusalCode.BadMeta, $"unexpected envelope type: {meta.Type}");
        }
    }

    /// <summary>"Hand over" on the page: the app's next claim gets the packet. Only the session that opened
    /// the request, only while the code is shown.</summary>
    /// <exception cref="LoginException">404 sid-expired for another session or a stale request, 409 in-progress when there is nothing to confirm</exception>
    public Task ApproveAsync(string sid, string owner, CancellationToken ct = default) =>
        ChangeAsync<bool>(sid, entry =>
        {
            if (entry.Owner != owner) throw new LoginException(404, RefusalCode.SidExpired, "save request expired");
            if (entry.State != SaveState.Waiting) throw new LoginException(409, RefusalCode.InProgress, "nothing to confirm for this request");
            entry.State = SaveState.Approved;
            Restart(entry);
            return Change<bool>.Set(() => true);
        }, ct);

    /// <summary>"Decline" (or closing the dialog) on the page: the request is over, the packet is wiped; an app
    /// that waits gets the refusal declined.</summary>
    /// <exception cref="LoginException">404 sid-expired for another session or a stale request, 409 in-progress when the request is settled</exception>
    public Task DeclineAsync(string sid, string owner, CancellationToken ct = default) =>
        ChangeAsync<bool>(sid, entry =>
        {
            if (entry.Owner != owner) throw new LoginException(404, RefusalCode.SidExpired, "save request expired");
            if (!Open.Contains(entry.State)) throw new LoginException(409, RefusalCode.InProgress, "nothing to decline for this request");
            entry.State = SaveState.Declined;
            entry.Packet = null;
            entry.Code = null;
            return Change<bool>.Set(() => true);
        }, ct);

    /// <summary>Poll from the page. Only the session that opened the request sees it; to another one it looks
    /// expired. In waiting the poll carries the code to show next to the buttons and the address that asks.</summary>
    public async Task<SavePoll> PollAsync(string sid, string owner, CancellationToken ct = default)
    {
        var entry = await _store.GetAsync(sid, ct);
        if (entry is null || entry.Owner != owner) return new SavePoll("expired");
        var now = _now();
        if (Open.Contains(entry.State) && entry.ExpiresAt < now) return new SavePoll("expired");
        var state = StateName(entry.State);
        return entry.State switch
        {
            SaveState.New or SaveState.Challenged or SaveState.Approved => new SavePoll(state, ExpiresInMs: entry.ExpiresAt - now),
            SaveState.Waiting => new SavePoll(state, ExpiresInMs: entry.ExpiresAt - now, Code: entry.Code, Sender: entry.Sender),
            SaveState.Delivered => new SavePoll(state, Sender: entry.Sender),
            SaveState.Saved => new SavePoll(state, Sender: entry.Sender, Saved: entry.Saved),
            _ => new SavePoll(state),
        };
    }

    /// <summary>The state as the poll and <see cref="SaveStateEvent"/> name it.</summary>
    public static string StateName(SaveState state) => state switch
    {
        SaveState.New => "new",
        SaveState.Challenged => "challenged",
        SaveState.Waiting => "waiting",
        SaveState.Approved => "approved",
        SaveState.Delivered => "delivered",
        SaveState.Saved => "saved",
        SaveState.Cancelled => "cancelled",
        _ => "declined",
    };

    /// <summary>meta.data.saved of sk-save-done: a whole number from zero up; anything else is no count.</summary>
    private static int? SavedOf(JsonElement data) =>
        data.TryGetProperty("saved", out var saved) && saved.ValueKind == JsonValueKind.Number && saved.TryGetDouble(out var n)
        && n >= 0 && n <= int.MaxValue && n == Math.Floor(n)
            ? (int)n
            : null;

    /// <summary>Every step of the exchange gives the person one more TTL.</summary>
    private void Restart(SavePending entry) => entry.ExpiresAt = _now() + Wire.Ms(Ttl);

    /// <summary>One change of a live request, see <see cref="Wire.ChangeAsync"/>; a new state is reported to OnState.</summary>
    private Task<T> ChangeAsync<T>(string sid, Func<SavePending, Change<T>> step, CancellationToken ct)
    {
        var before = SaveState.New;
        return Wire.ChangeAsync(
            _store,
            () => LiveAsync(sid, ct),
            Lifetime,
            entry =>
            {
                before = entry.State;
                return Task.FromResult(step(entry));
            },
            entry => entry.State == before ? Task.CompletedTask : Wire.ReportAsync(_onState, new SaveStateEvent(sid, StateName(entry.State), entry.Owner)),
            ct);
    }

    private async Task<SavePending> LiveAsync(string sid, CancellationToken ct)
    {
        var entry = await _store.GetAsync(sid, ct);
        if (entry is null || entry.ExpiresAt < _now())
            throw new LoginException(404, RefusalCode.SidExpired, "save request expired, refresh the QR code");
        return entry;
    }

    /// <summary>A settled request waits for the page one more TTL.</summary>
    private TimeSpan Lifetime(SavePending entry) => TimeSpan.FromMilliseconds(Math.Max(0, entry.ExpiresAt + Wire.Ms(Ttl) - _now()));
}

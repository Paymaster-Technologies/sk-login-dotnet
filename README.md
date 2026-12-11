# Sign in with Secret Keeper for .NET (SK login)

Passwordless sign-in for a website: the user scans a QR code with the
Secret Keeper app (or opens it with a button on the phone), confirms in
the app, and the server receives their `sk1…` address and decides who
gets in. The server and the app exchange encrypted envelopes; the server
sees only the user's address.

The same exchange fills a form from the user's vault: the page asks for a
card, a login or personal data, the user confirms in the app, and the
fields fill in ([Data requests](#data-requests)).

This is the .NET implementation of the same protocol as
[Paymaster-Technologies/sk-login](https://github.com/Paymaster-Technologies/sk-login) (Node:
core, NestJS module and browser widget). The servers are interchangeable:
the widget from that repository works with this server unchanged, and
the cryptography is verified against the app with the same test vectors.

| Package | What it is |
| --- | --- |
| [`Paymastech.SkLogin`](src/Paymastech.SkLogin) | The protocol without any web framework dependency: envelope cryptography (X25519, XChaCha20-Poly1305, BIP-39, bech32), sign-in (`SkLogin<TUser>`) and data requests (`SkDataRequest`), challenge code, verification, request stores. `net7.0`, `net8.0`. |
| [`Paymastech.SkLogin.AspNetCore`](src/Paymastech.SkLogin.AspNetCore) | `AddSkLogin` + `MapSkLogin`: `/sk/login` and `/sk/request` for the app, browser endpoints for the widget, QR as SVG. Minimal APIs, also suitable for apps built on MVC controllers. |
| [`examples/AspNetCoreDemo`](examples/AspNetCoreDemo) | A working application: module + widget + cookie session + a card form filled from the vault, plus a phone emulation for development. |

## Quick start

```bash
dotnet add package Paymastech.SkLogin.AspNetCore
```

Until the packages are published to NuGet, the `.nupkg` files are attached to the
[release](https://github.com/Paymaster-Technologies/sk-login-dotnet/releases/latest):
download both into a folder and add it as a source
(`dotnet nuget add source ./packages -n sk-login-local`).

```csharp
using Paymastech.SkLogin;
using Paymastech.SkLogin.AspNetCore;

builder.Services.AddSkLogin<User>(o =>
{
    o.Mnemonic = builder.Configuration["SK_SERVER_MNEMONIC"];   // 12 BIP-39 words, see "Secrets"
    o.Target = new SkLoginTarget
    {
        Site = "api.example.com",            // your public host (or host/path): goes into the QR, see "How the app finds your server"
    };
    // Who gets in: called once after confirmation, receives the sk1… address
    o.Access = async address =>
    {
        var user = await users.FindByAddressAsync(address);
        return user is null ? AccessDecision<User>.Denied("unknown-address") : AccessDecision<User>.Granted(user);
    };
    // The browser learned about admission: issue a session. The return value is merged into the JSON response.
    o.OnAuthenticated = async (user, http) =>
    {
        await http.SignInAsync(principalFor(user));        // or your own cookie/JWT
        return new { userId = user.Id };
    };
});

var app = builder.Build();
app.MapSkLogin<User>("/api/sk");   // POST /sk/login and /sk/request for the app, browser routes under /api/sk
```

For access to the container there is an overload `AddSkLogin<User>((sp, o) => …)`.
The `/sk/login` and `/sk/request` endpoints read the `text/plain` body
themselves; body size limits and MVC binding do not apply to them.

Sign-in page: the widget comes from
[`@paymastech/sk-login-widget`](https://github.com/Paymaster-Technologies/sk-login/tree/main/packages/widget)
(npm package with an ESM build, or the single file `sk-login-widget.global.js`
with no framework; a copy of the latter lives in `examples/AspNetCoreDemo/wwwroot`):

```html
<script src="/sk-login-widget.js"></script>
<button id="login">Sign in</button>
<script>
  const login = SkLoginWidget.mountSkLogin({
    apiBase: '/api/sk',
    lang: 'en',
    onSuccess: (extra) => location.reload(),   // extra = what OnAuthenticated returned
  });
  document.getElementById('login').onclick = () => login.open();
</script>
```

## Data requests

A page asks the user's vault for a record of a kind: `card-details`
(`holder`, `pan`, `exp`, `billingAddress`), `login-password` (`site`,
`login`, `password`) or `personal-data` (`name`, `birthdate`, `phone`,
`email`, `address`). The user sees the site and the list of fields in the
app, picks a record and confirms; the values reach your server in an
encrypted envelope and are handed to the page that asked, once. The card
security code is not in the dictionary: Secret Keeper never sends it, the
payer types it on the page.

```csharp
builder.Services.AddSkLogin<User>(o =>
{
    o.Mnemonic = builder.Configuration["SK_SERVER_MNEMONIC"];
    o.Target = new SkLoginTarget { Site = "shop.example.com" };
    o.Access = address => ValueTask.FromResult(AccessDecision<User>.Denied("no-sign-in"));   // or your sign-in rule
    o.DataRequest = new SkDataRequestServiceOptions
    {
        // Which page session a request belongs to: only this session receives the values.
        // null (no session) answers 401.
        Owner = http => ValueTask.FromResult(
            http.Request.Cookies.TryGetValue("session", out var token) ? SkDataRequest.OwnerKey(token) : null),
    };
});

app.MapSkLogin<User>("/api/sk");
```

```html
<script src="/sk-login-widget.js"></script>
<button id="fill">Fill from Secret Keeper</button>
<script>
  const fill = SkLoginWidget.mountSkRequest({
    apiBase: '/api/sk',
    lang: 'en',
    onFilled: ({ values }) => {            // { holder, pan, exp }
      for (const key in values) document.getElementById(key).value = values[key];
    },
  });
  // The whole card-details dictionary, or only the fields the form has:
  document.getElementById('fill').onclick = () => fill.open('card-details', { fields: ['holder', 'pan', 'exp'] });
</script>
```

What the module guarantees and what stays with you:

- `Owner` ties a request to the page session that opened it. The values
  are returned on `request/status` once, to that session only; to any
  other session the request looks expired. The page session does not have
  to be a sign-in: a random token in an `HttpOnly` cookie is enough (the
  demo does exactly that).
- The server takes from the app's envelope only the keys it issued for the
  request and drops everything else, so a narrowed request (`fields`) never
  yields more than was asked.
- The values wait in the request store from the app's envelope until the
  first poll that returns them and are wiped on that poll. A request the
  page never picked up is dropped after its lifetime plus one more (up to
  4 minutes by default), on the next access to the store: the default
  in-process store has no cleanup timer. The module neither logs nor
  persists the values. What the page and your server do with them next
  (card data in particular) is your responsibility: see the PCI DSS notes
  at [secretkeeper.net/pci-dss](https://secretkeeper.net/pci-dss).
- `Access` is required even when the site uses data requests only: it
  governs sign-in, and a service without sign-in refuses everyone as above.
  Data requests have no access list: any Secret Keeper user may hand over
  a record to the page they are looking at.

### What the data is for

A payment page knows what the card is asked for: the shop, the amount, the
order. Give these lines to the app, and the payer sees them on the consent
screen before confirming, right under the name of the service:

```csharp
o.DataRequest = new SkDataRequestServiceOptions
{
    Owner = /* ... */,
    Items = (http, kind) =>
    {
        var order = orders.OfSession(http);
        return ValueTask.FromResult<IReadOnlyList<ContextItem>?>(new[]
        {
            new ContextItem("Shop", order.Shop),
            new ContextItem("Amount", order.AmountText),   // a ready string: "100.00 USD"
            new ContextItem("Order", order.Title),
        });
    },
};
```

`Items` is called on `request/init`. Take the lines from your own data
about the session, never from the request body: the page must not be able
to name its own amount. Name and value are strings, the app shows them as
they are and does not parse them, so format and localize them yourself
(the page language is the best guess for the language of the app). Keep
them short, two to four lines. They travel inside the encrypted challenge
(protocol § 4.5, challenge v2), before the browser context lines
(`Describe`), and never in the QR. With the core package the same list is
the `items` argument of `SkDataRequest.InitAsync`.

### Test mode

On a staging environment you do not want real cards and passwords. With
`DataRequest.TestMode = true` the QR carries `mode=test`, and the app sends
every value partly masked: letters and digits become `*`, separators stay,
the edges of a longer value stay visible (`4111 1111 1111 1111` arrives as
`41** **** **** **11`, `12/29` as `1*/*9`, `123` as `***`). The app tells
the user that the data go out masked, and marks its envelopes;
`request/status` then answers `{ state: "filled", …, masked: true }` and
the widget passes `masked: true` to `onFilled`. Treat such values as a
sample of the format, not as data: do not store them. Keep the option off
in production: the form would be filled with asterisks.

## How the app finds your server

The QR (and the `sk://` link) carries the request together with who you
are: `https://secretkeeper.net/auth?v=1&sid=…&site=<site>&address=<sk1…>`
(`…/request?…&kind=<kind>` for a data request). The app shows `<site>` to
the user, encrypts its envelopes to `<address>` and posts them to
`https://<site>/sk/login` and `https://<site>/sk/request`: the endpoints
are derived from the site by convention (protocol § 4.5-4.6), there is no
registry and no release of the app per service. The address in the QR is
treated like the address in a contact's QR: it only says whom to encrypt
to, and the two-step challenge proves that the server holds the matching key.

So a service needs three things:

1. A server mnemonic (once, keep it as a secret):
   `string.Join(' ', Identity.GenerateMnemonic())` or from the demo:
   `dotnet run --project examples/AspNetCoreDemo -- --mnemonic`.
2. `Target = new SkLoginTarget { Site = "<site>" }`, where `<site>` is the
   public host of your site in the form the app accepts: lowercase ASCII,
   at least one dot, no scheme or port; IDN hosts in punycode. `localhost`
   and IP literals are not sites. A path may follow the host, see below.
3. `POST https://<site>/sk/login` (and `/sk/request` for data requests)
   reachable from the internet over HTTPS (`MapSkLogin` maps them at the
   root of the application, whatever prefix you choose for the browser
   routes). The app checks nothing else: `GET target` is a public
   description for people and tooling.

### An application below the root of the host

When your application does not own the root of its host (an IIS virtual
application, `UsePathBase`, a reverse proxy location), put its path into
the site:

```csharp
o.Target = new SkLoginTarget { Site = "example.com/my_application" };
```

The QR then carries `site=example.com/my_application`, and the app posts to
`https://example.com/my_application/sk/login` and
`https://example.com/my_application/sk/request`. Nothing else changes:
`MapSkLogin` maps `/sk/login` and `/sk/request` at the root of the
application, and under a path base those routes already answer below the
path. The `/sk/` segment itself is fixed by the protocol.

- The path is one or more segments of letters, digits and `. _ ~ -`
  separated by `/`, at most 64 characters with the leading slash; no
  trailing slash, no `.` or `..` segment, no percent-encoding, no query.
  The host is lower-cased, the case of the path is kept.
- The user sees the whole site, path included, on the consent screen of
  the app, and the same value travels in every envelope
  (`meta.data.target`); the server compares it with its own as a whole.
  `example.com` and `example.com/my_application` are different services.
- Secret Keeper builds up to 1.1.27 do not know sites with a path: they
  refuse such a link ("update the app") and send nothing. Until your users
  have a newer build, give the application its own host name or route
  `/sk/*` of the host root to it and keep the bare host in `Site`.

Apps built into Secret Keeper (whose URL and server address ship with the
app) use `Target = new SkLoginTarget { Id = "<id>" }` instead; the QR then
carries `target=<id>` (`PublicUrl` then sets the origin shown by
`GET target`). A site that moved from such an embedded entry to
`Site` lists the old id in `LegacyTargets`: older app builds still send it
to the old `<prefix>/login` route, which `MapSkLogin` keeps as an alias.

## Secrets and environment

- `SK_SERVER_MNEMONIC`: 12 words. The server keys are derived from it. A
  leak means the ability to impersonate the service to the app. Keep it in
  a secret manager / user-secrets, never log it. Instead of a mnemonic you
  can pass a ready `Identity` (`Identity.DeriveIdentityKeys`).
- The module makes no network calls: everything happens between your
  server, the browser and the user's phone.

## HTTP API

The app's routes are fixed by the protocol; the browser routes live under
the prefix you pass to `MapSkLogin` (`/api/sk` by default). All of them
are relative to the root of the application (its path base). Every response
except `GET target` carries `Cache-Control: no-store`.

| Method and path | Caller | Request | Response |
| --- | --- | --- | --- |
| `POST /sk/login` | app | `text/plain`, envelope | challenge envelope as `text/plain` (for `sk-login`), `{ sent: true }` (for `sk-login-code`), `204` (for `sk-login-cancel`) or `4xx { error, message }` |
| `POST <prefix>/login` | older app builds | same | same; alias of `/sk/login` for an embedded id listed in `LegacyTargets` |
| `POST <prefix>/init` | browser | empty | `{ sid, payloadUrl, schemeUrl, expiresAt, ttlMs, qrSvg? }` |
| `GET <prefix>/status?sid=` | browser | | `{ state, reason?, ...extra }`, `state`: `new`, `challenged`, `authenticated`, `denied`, `cancelled`, `expired` |
| `POST <prefix>/code` | browser | `{ sid, code }` | `{ ok: true, ...extra }`, `403 { denied, reason, message }` or `4xx { error, message }` |
| `GET <prefix>/target` | people | | `{ id, site?, v, url, requestUrl?, serverAddress, checkDigits }`; for a site `url` and `requestUrl` are `https://<site>/sk/…` |
| `POST /sk/request` | app | `text/plain`, envelope | challenge envelope as `text/plain` (for `sk-data-request`), `204` (for `sk-data` and `sk-data-cancel`) or `4xx { error, message }` |
| `POST <prefix>/request/init` | page with a session | `{ kind, fields? }` | `{ sid, kind, fields, payloadUrl, schemeUrl, expiresAt, ttlMs, expiresInMs, qrSvg? }` |
| `GET <prefix>/request/status?sid=` | page with a session | | `{ state, expiresInMs? }`, `state`: `new`, `challenged`, `cancelled`, `expired`; once `{ state: "filled", values, sender, filledAt, masked? }` (`masked: true` when the app sent the values masked, see "Test mode") |

The three data request routes answer `404 { error: "not-configured" }`
until `DataRequest` is set; the two page routes answer
`401 { error: "unauthorized" }` when `Owner` returns null.

| `error` code | Status | When |
| --- | --- | --- |
| `bad-envelope` | 400 / 413 | the body is not an envelope, failed to decrypt, is addressed to another server, or is too large |
| `bad-meta` | 400 | meta lacks `type`/`sid` (or `kind` in a data request), the target is another service (neither `Site`/`Id` nor a `LegacyTargets` entry) or the type is unknown |
| `in-progress` | 409 | a request from another address is already in progress for this sid, or a code/cancel arrived without a request |
| `sid-expired` | 404 | sid not found or expired (2 minutes by default) |
| `code-invalid` | 400 / 410 | the code did not match; after 5 attempts the request is closed (410) |
| `access-denied` | 403 | `Access` returned `Denied`; `reason` carries its reason |
| `kind-mismatch` | 400 | data request: the app sent another kind than the page asked for, or values that are not a record of strings |
| `bad-kind`, `bad-fields` | 400 | `request/init`: `kind` is not a record type, or `fields` is not a list of keys of its dictionary |

`OnAuthenticated` is called exactly once per request: on the first
`status` with `authenticated` or on a successful `code`. Further `status`
calls for that sid answer `expired`.

## Options

| Option | Default | Meaning |
| --- | --- | --- |
| `Mnemonic` or `Identity` | one is required | server identity |
| `Target.Site` | one of `Site`/`Id` | the site: a host, optionally with a path; goes into the QR with the server address and into `meta.data.target` |
| `Target.Id` | one of `Site`/`Id` | embedded target id for apps built into Secret Keeper; the QR carries `target=<id>` |
| `Target.LegacyTargets` | | other `meta.data.target` values to accept, e.g. the embedded id a site had before `Site` |
| `Target.PublicUrl` | from `Host` and `X-Forwarded-Proto` | origin of the `url` in `GET target` for a service with `Id`; a `Site` gives its URLs itself |
| `Access(address)` | required | `AccessDecision<T>.Granted(user)` or `.Denied(reason, message?)` |
| `OnAuthenticated(user, HttpContext)` | | session, cookie, token; the return value goes into the JSON for the browser |
| `Store` | `MemoryPendingStore<T>` | request store, see "Multiple replicas" |
| `Ttl` | 2 minutes | sid lifetime |
| `TrustProxy` | `true` | take the IP from the last `X-Forwarded-For` element |
| `Geo(ip)` | | city and country for the context shown in the app |
| `Describe(ctx, lang)` | built-in | custom context lines |
| `Messages` | ru/en | override messages (for example `Messages.En with { AccessDenied = "…" }`) |
| `Qr` | `true` | include `qrSvg` in `init` (QRCoder) |
| `MaxBodyBytes` | 16 KiB | envelope body limit of `/sk/login` |
| `DataRequest` | off | data requests; the fields below |
| `DataRequest.Owner(HttpContext)` | required | key of the page session a request belongs to, null without a session |
| `DataRequest.Items(HttpContext, kind)` | none | lines about the request for the consent screen of the app, see "What the data is for" |
| `DataRequest.Store` | `MemoryDataRequestStore` | data request store, see "Multiple replicas" |
| `DataRequest.Ttl` | `Ttl` | data request lifetime |
| `DataRequest.TestMode` | `false` | a staging environment: the QR asks the app for masked values, see "Test mode" |
| `DataRequest.MaxBodyBytes` | 64 KiB | envelope body limit of `/sk/request` |

`SkLoginService<TUser>` is registered in DI: through it you can call
`Core.InitAsync / PollAsync / SubmitCodeAsync` (and `Request.InitAsync /
PollAsync` for data requests) from your own controllers if the standard
endpoints do not fit (for example, to finish the sign-in inside your own
SSO pipeline).

## Multiple replicas

A request lives for 2 minutes and spans three calls from two clients (browser
and phone). With `MemoryPendingStore` they must land on the same process.
With several instances you need sticky sessions by `sid` or your own
`IPendingStore<TUser>` on top of Redis or a database:

```csharp
public interface IPendingStore<TUser>
{
    Task<Pending<TUser>?> GetAsync(string sid, CancellationToken ct = default);
    Task SetAsync(Pending<TUser> entry, TimeSpan ttl, CancellationToken ct = default);
    Task DeleteAsync(string sid, CancellationToken ct = default);
}
```

`Pending<TUser>` is serialized by `System.Text.Json` as is; `SetAsync`
is `SET sid json PX ttl`.

Data requests have their own store, `IDataRequestStore`, of the same
shape over `DataPending`. Between the app's envelope and the page's poll
an entry holds the values the user sent (a card number among them): the
external store must honour the `ttl` and must not be one that is logged
or backed up in the clear.

## Development

```bash
dotnet test                                   # 75 tests: app vectors, protocol, HTTP
dotnet run --project examples/AspNetCoreDemo  # http://localhost:5000, random mnemonic
DEMO_FAKE_PHONE=1 dotnet run --project examples/AspNetCoreDemo   # plus POST /demo/phone?sid=… and /demo/phone/data?sid=…
SK_SITE=example.com/my_application SK_PATH_BASE=/my_application dotnet run --project examples/AspNetCoreDemo   # below the root of the host
SK_TEST_MODE=1 dotnet run --project examples/AspNetCoreDemo   # data requests in the test mode: masked values
node tools/cross-check/phone.mjs http://localhost:5000 [/my_application]   # the Node core as the app against the running demo
dotnet pack -c Release -o ./artifacts
```

Test vectors: `tests/Paymastech.SkLogin.Tests/Fixtures/test_vectors.json`
(generator `secret_keeper/tools/test_vectors`) and `app_fixtures.json`
(envelopes recorded by the app itself). Compatibility with the Node core
is checked with a live run, `tools/cross-check/phone.mjs`: a "phone" built
on `@paymastech/sk-login-core` completes a sign-in and a card request
against the running demo, at the root of the host and below it (needs a
built checkout of the Node repository next to this one, or `SK_LOGIN_CORE`).

## License

MIT.

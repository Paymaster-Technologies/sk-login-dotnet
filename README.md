# Sign in with Secret Keeper for .NET (SK login)

Passwordless sign-in for a website: the user scans a QR code with the
Secret Keeper app (or opens it with a button on the phone), confirms in
the app, and the server receives their `sk1…` address and decides who
gets in. The server and the app exchange encrypted envelopes; the server
sees only the user's address.

The same exchange fills a form from the user's vault: the page asks for a
card, a login or personal data, the user confirms in the app, and the
fields fill in ([Data requests](#data-requests)). In the other direction
the site hands records to the user's vault
([Saving to the vault](#saving-to-the-vault-draft), a draft in a
pre-release), and can ask such a record back
([Getting a record back](#getting-a-record-back-draft), a draft too).

This is the .NET implementation of the same protocol as
[Paymaster-Technologies/sk-login](https://github.com/Paymaster-Technologies/sk-login) (Node:
core, NestJS module and browser widget). The servers are interchangeable:
the widget from that repository works with this server unchanged, and
the cryptography is verified against the app with the same test vectors.
For Python there is
[Paymaster-Technologies/sk-login-python](https://github.com/Paymaster-Technologies/sk-login-python)
(a pre-release: sign-in and data requests).

| Package | What it is |
| --- | --- |
| [`Paymastech.SkLogin`](src/Paymastech.SkLogin) | The protocol without any web framework dependency: envelope cryptography (X25519, XChaCha20-Poly1305, BIP-39, bech32), sign-in (`SkLogin<TUser>`), data requests (`SkDataRequest`) and saving to the vault (`SkSave`, a draft), challenge code, verification, request stores. `net7.0`, `net8.0`. |
| [`Paymastech.SkLogin.AspNetCore`](src/Paymastech.SkLogin.AspNetCore) | `AddSkLogin` + `MapSkLogin`: `/sk/login`, `/sk/request` and `/sk/save` for the app, browser endpoints for the widget, QR as SVG. Minimal APIs, also suitable for apps built on MVC controllers. |
| [`Paymastech.SkLogin.Redis`](src/Paymastech.SkLogin.Redis) | Request stores in Redis (StackExchange.Redis) for a service on several replicas: atomic by revision, entries encrypted with a key derived from the server seed phrase. See ["Running in a cluster"](#running-in-a-cluster). |
| [`examples/AspNetCoreDemo`](examples/AspNetCoreDemo) | A working application: module + widget + cookie session + a card form filled from the vault, sample records saved to the vault, events instead of polling, optionally several replicas on one Redis, plus a phone emulation for development. |

## Quick start

```bash
dotnet add package Paymastech.SkLogin.AspNetCore
```

Until the packages are published to NuGet, the `.nupkg` files are attached to the
[release](https://github.com/Paymaster-Technologies/sk-login-dotnet/releases/latest):
download them into a folder (`Paymastech.SkLogin` and
`Paymastech.SkLogin.AspNetCore`, plus `Paymastech.SkLogin.Redis` for a
service on several replicas) and add it as a source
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

## Saving to the vault (draft)

> A draft: protocol § 4.8 is not final and the format may still change.
> It ships only in pre-releases (now `0.7.0-beta.2`) and needs a Secret
> Keeper build that knows the exchange (a beta; released builds answer
> that the link is not supported). Do not build production flows on it yet.

The `.nupkg` files of the pre-release are attached to its
[release](https://github.com/Paymaster-Technologies/sk-login-dotnet/releases/tag/v0.7.0-beta.2);
the widget with `mountSkSave` is `@paymastech/sk-login-widget`
`0.12.0-beta.1` from the Node repository.

The mirror of a data request: the site hands records to the person and
the app stores them in the vault. The records travel in an envelope
encrypted to the app, never in a link: the link (the QR, the button)
carries only a one-time sid, the site and the server address, as in
sign-in. The app asks the person once, on its own screen, with the
records in front of them; the page never sees what was saved, only how
many records.

```csharp
// server: records come from your own data for the session, never from the page
builder.Services.AddSkLogin<User>(o =>
{
    // ...
    o.Save = new SkSaveServiceOptions
    {
        Owner = http => ValueTask.FromResult(
            http.Request.Cookies.TryGetValue("session", out var token) ? SkDataRequest.OwnerKey(token) : null),
        Offer = async (http, payload) =>
        {
            var user = await sessions.UserOfAsync(http);
            var id = payload.ValueKind == JsonValueKind.Object && payload.TryGetProperty("card", out var card) ? card.GetString() : null;
            var gift = await giftCards.IssuedForAsync(user, id);
            if (gift is null) return null;                  // 404 nothing-to-save
            return new SaveOffer(
                new[]
                {
                    new SaveRecord
                    {
                        Type = "shop.example:gift-card",    // your own type: <host>:<name>
                        TypeName = "Gift card",             // captions are yours, in the language of the page
                        Title = $"Gift card for {gift.AmountText}",
                        Description = "Name the code at the checkout.",
                        Fields = new[]
                        {
                            new SaveField { Key = "number", Name = "Number", Value = gift.Number, Copy = true },   // taken out of the record: a copy icon
                            new SaveField { Key = "code", Name = "Code", Value = gift.Code, Type = SaveFieldKind.Secret },  // a secret has the icon anyway
                        },
                    },
                },
                Address: user.SkAddress);                   // signed in through Secret Keeper: see below
        },
    };
});
```

```html
<script>
  const save = SkLoginWidget.mountSkSave({ apiBase: '/api/sk', lang: 'en', onSaved: ({ saved }) => showSaved(saved) });
  document.querySelector('#to-vault').addEventListener('click', () => save.open({ card: 'c-17' }));
</script>
```

`MapSkLogin` maps `POST /sk/save` for the app next to `/sk/login` and the
page routes `save/init`, `save/status`, `save/approve` and `save/decline`
under the prefix. A service that starts the request from its own
controller leaves `Offer` unset and calls
`SkLoginService<TUser>.InitSaveAsync(http, records, owner, address)`.

### Who gets the records

Whoever scans the QR first makes the request, so the server must know it
hands the records to the right person. There are two ways, and the server
picks one per request:

- **Bound to an address** (`Address` of the offer): the person signed in
  to the site through Secret Keeper, so the site knows their `sk1…`
  address. Only that profile gets the records, and it gets them at once,
  with no question on the page. Any other profile is refused
  (`access-denied`) and does not take the request. Use this whenever the
  address is known: it is the stronger way.
- **Confirmation on the page** (no `Address`): after the scan the app
  shows a code, the popup shows the same code with "Hand over" and
  "Decline". The records leave the server only after "Hand over". The
  person must compare the codes: a stranger who scanned the QR sees a code
  too, and only the comparison tells the two apart. This is as strong as
  the person is attentive.

### Records

A packet holds up to 20 records; the whole packet is at most 64 KiB.

| Property | Meaning |
| --- | --- |
| `Type` | A known type (`login-password`, `totp`, `text-note`, `links`): the app stores a record of its own kind. Or your own type `<host>:<name>`, lower-case: the app stores it in the general form ("site data") and shows it by your captions |
| `TypeName` | The type for the person ("Gift card"), at most 100 characters |
| `Title` | The record name, optional; without it the record is named `TypeName` |
| `Description` | What the record is and how to use it, optional, at most 500 characters |
| `Fields` | 1 to 30 fields: `SaveField { Key?, Name, Value, Type?, Copy? }`. `Name` is the caption (at most 60), `Value` a non-empty string (at most 4000), `Type` is `SaveFieldKind.Text` (default), `Secret` (masked in the app) or `Multiline`. `Key` names the field for a program (latin letters, digits, `. - _`), unique in the record. `Copy = true` marks an open value the person takes out of the record to paste elsewhere (a card number, a user name): the app puts a copy icon at it, as it does at a secret |

`Copy` is a hint for display and nothing else. Any value of a record is
copied by a tap on its row; the mark tells which open values the record
is kept for and which the person just reads (terms, an expiry date). A
`Secret` field does not need it. App builds that do not know the mark
skip it, and it does not come back with the record on a data request.
In a field of a known type that lands in a field of the app's own record
(`login` of a password) it has no effect.

Fields of the known types, selected by `Key`:

| Type | Keys | Conditions |
| --- | --- | --- |
| `login-password` | `site`, `login`, `password` | `password` is required. `site`, if given, must be your host or its subdomain (optionally with `http(s)://`, a port and a path); without it the app puts your host. A password for another site is refused: `foreign-site` |
| `totp` | `secret`, `issuer`, `account`, `algorithm`, `digits`, `period` | `secret` is required, base32; `algorithm` SHA1 / SHA256 / SHA512, `digits` 6 to 8, `period` 1 to 3600 |
| `text-note` | `text` | exactly this one field |
| `links` | `items` | exactly this one field: lines `- [title](url)` or `- url`, every address `http(s)://` |

Any other field of a `login-password` or a `totp` (another `Key` or no
`Key`) is kept in the record as an extra field under your caption.

The app refuses a packet as a whole if any record breaks these rules, so
the library checks the packet by the same rules before it issues a sid:
`InitAsync` throws `SavePacketException` (`Code`: `bad-packet`,
`bad-version`, `foreign-site`; the message says which record and why,
never a value), and `save/init` answers `500` with that code and writes
the message to the log (category `Paymastech.SkLogin`). The check runs on
the protocol's test vectors, the same ones the app's parser and the Node
library run on. `SavePacket.Check(text, site)` and
`SavePacket.Text(records, site)` are public for your own tests.

The three implementations also run one list of packets at the edges of
the rules (`save_edge_packets.json`, see "Development"). They differ on a
few of them: a dotless i or a long s in a TOTP secret or algorithm,
U+0085 around a number, a lone surrogate. On each of those the app
accepts and this library refuses; no packet of the list is refused by the
app and accepted here, so the library does not issue a sid for a packet
the app would turn down.

### What the page learns

`GET save/status` answers the session that opened the request:
`new`, `challenged` (the app scanned), `waiting` (with `code` and
`sender`: show the code and ask), `approved`, `delivered` (the records are
in the app, the person is looking at them), `saved` (with `saved`: how
many records of the packet are in the vault now, those that were already
there included), `cancelled` (declined in the app), `declined` (on the
page), `expired`. The records are wiped from the store the moment they
are handed over or the request ends; they are never logged.

The app reports `saved` once, without waiting for an answer. If that
report is lost, the page stays in `delivered` until the time runs out and
the widget says that the outcome is unknown. Do not tie anything
irreversible to `saved`.

## Getting a record back (draft)

> A draft: this part of protocol § 4.6 ("A service's own type") is not
> final and the format may still change. It ships only in pre-releases
> (now `0.7.0-beta.2`, the `.nupkg` files are attached to its
> [release](https://github.com/Paymaster-Technologies/sk-login-dotnet/releases/tag/v0.7.0-beta.2))
> and needs a Secret Keeper build that knows it (a beta; released builds
> answer that the link is not supported). Do not build production flows
> on it yet.

A record the site gave to the vault under its own type
(`shop.example:gift-card`, see "Saving to the vault") can be asked back.
It is a data request whose `kind` is that type: the same routes, the same
popup, the same three envelopes. Nothing new in the options: `DataRequest`
is enough.

```csharp
// without the web framework
var init = await data.InitAsync("shop.example:gift-card", owner, ctx);                           // the whole record
var part = await data.InitAsync("shop.example:gift-card", owner, ctx, fields: new[] { "code" }); // only the field with key "code"
// ...
var poll = await data.PollAsync(sid, owner);   // poll.State == "filled" -> poll.Record and poll.Values
```

```html
<script>
  const back = SkLoginWidget.mountSkRequest({
    apiBase: '/api/sk',
    onFilled: ({ record, values, sender }) => {
      // record: { type, typeName, title?, description?, fields: [{ key?, name, value, type? }] }
      // values: the same values by key, for the fields that have one
      showCard(record.title, values.number, values.code);
    },
  });
  button.addEventListener('click', () => back.open('shop.example:gift-card'));
  // only some fields: back.open('shop.example:gift-card', { fields: ['code'] })
</script>
```

The widget with `record` in `onFilled` is `@paymastech/sk-login-widget`
`0.12.0-beta.1` from the Node repository. `POST request/init` takes any
type with a colon as the service's own: if your page must ask only for
certain types, check `kind` in a route of your own before it reaches the
module, as you would check any input of the page.

What the app does with such a link:

- It offers only the records **this site** saved under **this type**: the
  record keeps the site it came from, and the app compares it with the
  `site` of the link as a whole, path included. A record of another site
  is never offered, whatever type name that site wrote. A record the
  person received from a contact fits like one received from the site.
- Several records fit: the app offers the first and lets the person pick
  another of them. No record fits: the app says so and sends nothing,
  your page waits until the request runs out.
- The consent screen shows the record with the captions of the fields
  that will be sent, never the values.
- The answer is a packet with that one record, in the form you gave it
  in; `Title` is the name the record has now (the person may have renamed
  it). With `fields`, only the fields with those keys come; a name the
  record does not have is simply absent.
- Records of known types (`login-password`, `totp`, `text-note`, `links`)
  are not returned this way: ask for a password with the kind
  `login-password`.

The server checks that the answer is a packet with exactly one record of
the type issued for the sid (otherwise `kind-mismatch`) and keeps only
the requested fields. `DataRequestPoll.Record` is that record
(`SaveRecord`), `Values` are its values by key, for the fields that have
one; `request/status` answers `{ state: "filled", values, record, … }`.
The test mode does not mask such a record: it is your own data.

**What it proves.** The sender's address is proven by the exchange; the
content of the record is the person's word, exactly like a form filled in
by hand, which this replaces. When you need to be sure of the content,
put your own signature or number into a field of the record when you
issue it and check it when it comes back.

## How the app finds your server

The QR (and the `sk://` link) carries the request together with who you
are: `https://secretkeeper.net/auth?v=1&sid=…&site=<site>&address=<sk1…>`
(`…/request?…&kind=<kind>` for a data request, `…/save?…` for saving to
the vault). The app shows `<site>` to the user, encrypts its envelopes to
`<address>` and posts them to `https://<site>/sk/login`,
`https://<site>/sk/request` and `https://<site>/sk/save`: the endpoints
are derived from the site by convention (protocol § 4.5-4.8), there is no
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
3. `POST https://<site>/sk/login` (and `/sk/request` for data requests,
   `/sk/save` for saving to the vault) reachable from the internet over HTTPS (`MapSkLogin` maps them at the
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
`https://example.com/my_application/sk/login`,
`https://example.com/my_application/sk/request` and
`https://example.com/my_application/sk/save`. Nothing else changes:
`MapSkLogin` maps `/sk/login`, `/sk/request` and `/sk/save` at the root of the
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
| `POST <prefix>/init` | browser | empty | `{ sid, payloadUrl, schemeUrl, expiresAt, ttlMs, expiresInMs, qrSvg? }` |
| `GET <prefix>/status?sid=` | browser | | `{ state, reason?, expiresInMs?, ...extra }`, `state`: `new`, `challenged`, `authenticated`, `denied`, `cancelled`, `expired`; `expiresInMs` for `new` and `challenged` is the time left by the server clock (the widget's countdown follows it) |
| `POST <prefix>/code` | browser | `{ sid, code }` | `{ ok: true, ...extra }`, `403 { denied, reason, message }` or `4xx { error, message }` |
| `GET <prefix>/target` | people | | `{ id, site?, v, url, requestUrl?, serverAddress, checkDigits }`; for a site `url` and `requestUrl` are `https://<site>/sk/…` |
| `POST /sk/request` | app | `text/plain`, envelope | challenge envelope as `text/plain` (for `sk-data-request`), `204` (for `sk-data` and `sk-data-cancel`) or `4xx { error, message }` |
| `POST <prefix>/request/init` | page with a session | `{ kind, fields? }`; `kind` is a record type of the dictionary or the service's own type (draft) | `{ sid, kind, fields, payloadUrl, schemeUrl, expiresAt, ttlMs, expiresInMs, qrSvg? }` |
| `GET <prefix>/request/status?sid=` | page with a session | | `{ state, expiresInMs? }`, `state`: `new`, `challenged`, `cancelled`, `expired`; once `{ state: "filled", values, sender, filledAt, masked? }` (`masked: true` when the app sent the values masked, see "Test mode"); for the service's own type also `record` (draft, see "Getting a record back") |
| `POST /sk/save` (draft) | app | `text/plain`, envelope | challenge envelope as `text/plain` (for `sk-save-request`); for `sk-save-claim` the packet envelope as `text/plain`, or `202` with an empty body while the page has not confirmed (the app repeats the claim); `204` (for `sk-save-done` and `sk-save-cancel`) or `4xx { error, message }` |
| `POST <prefix>/save/init` (draft) | page with a session | any JSON object, passed to `Save.Offer` | `{ sid, count, bound, payloadUrl, schemeUrl, expiresAt, ttlMs, expiresInMs, qrSvg? }`, `404 { error: "nothing-to-save" }`, `500 { error: "bad-packet" \| "bad-version" \| "foreign-site" }` when your records break the format (the reason is in the log of the service) |
| `GET <prefix>/save/status?sid=` (draft) | page with a session | | `{ state, expiresInMs }` for `new`, `challenged`, `approved`; `{ state: "waiting", code, sender, expiresInMs }`; `{ state: "delivered", sender }`; `{ state: "saved", sender, saved }`; `{ state }` for `cancelled`, `declined`, `expired` |
| `POST <prefix>/save/approve`, `POST <prefix>/save/decline` (draft) | page with a session | `{ sid }` | `204`, `404 { error: "sid-expired" }` (unknown, expired or another session's request), `409 { error: "in-progress" }` (nothing to confirm or decline in this state) |

The three data request routes answer `404 { error: "not-configured" }`
until `DataRequest` is set; the two page routes answer
`401 { error: "unauthorized" }` when `Owner` returns null. The save routes
do the same with `Save` and its `Owner`; `save/init` also answers
`not-configured` when `Save.Offer` is not set.

| `error` code | Status | When |
| --- | --- | --- |
| `bad-envelope` | 400 / 413 | the body is not an envelope, failed to decrypt, is addressed to another server, or is too large |
| `bad-meta` | 400 | meta lacks `type`/`sid` (or `kind` in a data request), the target is another service (neither `Site`/`Id` nor a `LegacyTargets` entry) or the type is unknown |
| `in-progress` | 409 | a request from another address is already in progress for this sid, or a code/cancel arrived without a request |
| `sid-expired` | 404 | sid not found or expired (2 minutes by default) |
| `code-invalid` | 400 / 410 | the code did not match; after 5 attempts the request is closed (410) |
| `access-denied` | 403 | `Access` returned `Denied`; `reason` carries its reason. Saving (draft): the request is bound to another Secret Keeper profile |
| `declined` | 403 | saving (draft): the person pressed "Decline" on the page; the waiting app gets this refusal |
| `kind-mismatch` | 400 | data request: the app sent another kind than the page asked for, or values that are not a record of strings; for the service's own type (draft): the answer is not a packet with exactly one record of the type asked, or none of the requested fields is in it |
| `bad-kind`, `bad-fields` | 400 | `request/init`: `kind` is neither a record type nor a service's own type, or `fields` is not a list of keys of its dictionary (for the service's own type: of field keys by the rules of the packet) |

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
| `Access(address)` | one of `Access`/`AccessByRequest` | `AccessDecision<T>.Granted(user)` or `.Denied(reason, message?)` |
| `AccessByRequest(address, AccessRequest)` | one of `Access`/`AccessByRequest` | the same decision with the request at hand: `Sid` ties it to the page's request (a second-factor step started for a known session), `Ctx` is the browser context from `init` |
| `OnAuthenticated(user, HttpContext)` | | session, cookie, token; the return value goes into the JSON for the browser |
| `Store` | `MemoryPendingStore<T>` | request store; a shared one is required on several replicas, see "Running in a cluster" |
| `OnState(LoginStateEvent)` | | a request changed its state (`Sid`, `State`): signal the page over your own channel instead of polling, see "Events instead of polling" |
| `Ttl` | 2 minutes | sid lifetime |
| `TrustProxy` | `true` | take the browser IP from `X-Forwarded-For`; `false` takes `Connection.RemoteIpAddress` (no proxy, or `UseForwardedHeaders` in the pipeline) |
| `TrustedProxies` | 1 | how many of your own proxies stand in front: 1 takes the last `X-Forwarded-For` entry, 2 (a balancer and an ingress) the second from the end, see "Behind several proxies" |
| `Geo(ip)` | | city and country for the context shown in the app |
| `Describe(ctx, lang)` | built-in | custom context lines |
| `Messages` | ru/en | override messages (for example `Messages.En with { AccessDenied = "…" }`) |
| `Qr` | `true` | include `qrSvg` in `init` (QRCoder) |
| `MaxBodyBytes` | 16 KiB | envelope body limit of `/sk/login` |
| `DataRequest` | off | data requests; the fields below |
| `DataRequest.Owner(HttpContext)` | required | key of the page session a request belongs to, null without a session |
| `DataRequest.Items(HttpContext, kind)` | none | lines about the request for the consent screen of the app, see "What the data is for" |
| `DataRequest.Store` | `MemoryDataRequestStore` | data request store, see "Running in a cluster" |
| `DataRequest.OnState(DataStateEvent)` | | a data request changed its state (`Sid`, `State`, `Owner`); no values in the event |
| `DataRequest.Ttl` | `Ttl` | data request lifetime |
| `DataRequest.TestMode` | `false` | a staging environment: the QR asks the app for masked values, see "Test mode" |
| `DataRequest.MaxBodyBytes` | 64 KiB | envelope body limit of `/sk/request` |
| `Save` (draft) | off | saving to the vault; the fields below, see "Saving to the vault (draft)" |
| `Save.Owner(HttpContext)` | required | key of the page session a request belongs to, null without a session |
| `Save.Offer(HttpContext, payload)` | none | what to hand over on `save/init`: `SaveOffer(Records, Address?, Items?)` or null for `nothing-to-save`; `payload` is the JSON object the page posted |
| `Save.Store` | `MemorySaveStore` | save request store, see "Running in a cluster" |
| `Save.OnState(SaveStateEvent)` | | a save request changed its state (`Sid`, `State`, `Owner`); no records and no code in the event |
| `Save.Ttl` | `Ttl` | save request lifetime; every step of the exchange restarts it |
| `Save.MaxBodyBytes` | 16 KiB | envelope body limit of `/sk/save` |

`SkLoginService<TUser>` is registered in DI: through it you can call
`Core.InitAsync / PollAsync / SubmitCodeAsync` (`Request.InitAsync /
PollAsync` for data requests, `InitSaveAsync / PollSaveAsync /
ApproveSaveAsync / DeclineSaveAsync` for saving) from your own controllers if the standard
endpoints do not fit (for example, to finish the sign-in inside your own
SSO pipeline).

## Running in a cluster

A request lives for 2 minutes and spans several HTTP calls from two
different clients: the browser (`init`, `status`) and the phone (the
envelopes to `/sk/login`, `/sk/request` and `/sk/save`). The phone comes from its own
network and knows nothing about the browser's connection, so no balancer
rule (sticky sessions, IP hash, a cookie) can bring both to one process.
With more than one replica the requests must live in a store all replicas
share. The default in-memory stores are for a single process only.

### Redis

```bash
dotnet add package Paymastech.SkLogin.Redis
```

```csharp
using Paymastech.SkLogin.Redis;
using StackExchange.Redis;

var redis = await ConnectionMultiplexer.ConnectAsync(builder.Configuration["Redis"]!);
var identity = Identity.FromMnemonic(builder.Configuration["SK_SERVER_MNEMONIC"]!);

builder.Services.AddSkLogin<User>(o =>
{
    o.Identity = identity;
    o.Target = new SkLoginTarget { Site = "example.com" };
    o.Access = access;
    o.Store = new RedisPendingStore<User>(redis.GetDatabase(), identity);
    o.DataRequest = new SkDataRequestServiceOptions
    {
        Owner = owner,
        Store = new RedisDataRequestStore(redis.GetDatabase(), identity),
    };
    // o.Save (a draft): Store = new RedisSaveStore(redis.GetDatabase(), identity)
});
```

What this gives and what it asks for:

- **Writes are atomic.** Every change of a request is written under the
  revision it was read with (one Lua script). Two replicas that handle
  calls for the same sid at the same moment cannot both win: the limit of
  5 code attempts holds, a second phone is refused, the session and the
  vault record are handed to the page exactly once, and the records of a
  save go to the app exactly once.
- **Redis does not see the data.** Between the app's envelope and the
  page's poll a data request holds what the user sent: a card number, a
  password. The entry is encrypted with a key derived from the server seed
  phrase; Redis keeps the sid, the revision and the time to live. After
  the page picks the result up, the key is deleted.
- **One seed phrase for all replicas.** The app encrypts to the address in
  the QR, and any replica must be able to open the envelope and the stored
  request. Every pod gets the same `SK_SERVER_MNEMONIC`.
- **Clocks in sync.** A replica compares the deadline of a request with
  its own clock; a skew between pods shifts the 2 minutes by as much.
- The admitted user (`TUser`) is stored with the request until the page
  picks the session up: it must survive `System.Text.Json`.

### A store of your own

Any store works (SQL, another key-value database) if it keeps this
contract:

```csharp
public interface ISidStore<TEntry> where TEntry : class, ISidEntry   // ISidEntry: string Sid, long Rev
{
    Task<TEntry?> GetAsync(string sid, CancellationToken ct = default);
    Task<bool> SetAsync(TEntry entry, TimeSpan ttl, long? expectedRev = null, CancellationToken ct = default);
    Task<bool> DeleteAsync(string sid, long? expectedRev = null, CancellationToken ct = default);
}
```

`IPendingStore<TUser>` is `ISidStore<Pending<TUser>>`, `IDataRequestStore`
is `ISidStore<DataPending>`, `ISaveStore` is `ISidStore<SavePending>`. With `expectedRev` a write or a delete goes
through only if the stored entry has exactly that `Rev`; otherwise nothing
changes and the answer is `false`. The comparison and the write must be one
atomic step of the store: `UPDATE … WHERE sid = @sid AND rev = @rev` and
the affected row count in SQL, a script or a transaction elsewhere. A
`GetAsync` followed by a `SetAsync` is not atomic. Without `expectedRev`
the operation is unconditional and answers `true`. The store never changes
`Rev` itself and drops an entry after `ttl`.

`GetAsync` returns a copy and `SetAsync` keeps one: both entries go
through `System.Text.Json` as they are. Encrypt what you store with
`EntrySeal` from the core (`new EntrySeal(identity).Seal(entry)` gives a
string, `Open<TEntry>(sid, sealedEntry)` the entry back): the same
encryption the Redis package uses. `StoreContract` in
`tests/Paymastech.SkLogin.Tests/StoreTests.cs` is the test suite the
built-in stores pass; run it against yours.

### Events instead of polling

By default the page asks `status` every 2 seconds while the popup is open.
On a busy service that is a steady stream of calls that mostly answer
"nothing yet". The service can tell you the moment a request changes:
`OnState` is called after a change is stored, with `challenged` (the app
scanned), then `authenticated` / `denied` / `cancelled` for a sign-in or
`filled` / `cancelled` for a data request. Deliver it to the page over
the channel you have. With SignalR:

```csharp
public sealed class SkEventsHub : Hub
{
    // The page watches the sid of the request it opened.
    public Task Watch(string sid) => Groups.AddToGroupAsync(Context.ConnectionId, sid);
}

builder.Services.AddSignalR();   // on several replicas add a backplane: .AddStackExchangeRedis(…)
builder.Services.AddSkLogin<User>((services, o) =>
{
    var hub = services.GetRequiredService<IHubContext<SkEventsHub>>();
    o.OnState = change => hub.Clients.Group(change.Sid).SendAsync("changed", change.Sid);
    o.DataRequest = new SkDataRequestServiceOptions
    {
        Owner = owner,
        OnState = change => hub.Clients.Group(change.Sid).SendAsync("changed", change.Sid),
    };
    // …
});

app.MapHub<SkEventsHub>("/sk-events");
```

```js
const connection = new signalR.HubConnectionBuilder().withUrl('/sk-events').withAutomaticReconnect().build();
const started = connection.start();

// (sid, onSignal) => unsubscribe: what the widget's transport takes as `subscribe`
const subscribe = (sid, onSignal) => {
  const onChanged = (changed) => { if (changed === sid) onSignal(); };
  connection.on('changed', onChanged);
  started.then(() => connection.invoke('Watch', sid));
  return () => connection.off('changed', onChanged);
};

SkLoginWidget.mountSkRequest({
  kind: 'card-details',
  transport: { ...SkLoginWidget.httpRequestTransport('/api/sk'), subscribe },
  onFilled: (values) => { /* … */ },
});
```

The widget asks `status` when signalled, see
["Events instead of polling"](https://github.com/Paymaster-Technologies/sk-login/tree/main/packages/widget#events-instead-of-polling)
in the widget README.

Two rules keep this as safe as polling:

- **The event is only a signal.** It has no user, no session and no
  values, and the channel must not carry them either. The page reacts by
  calling `status` with its own session, and only the session that opened
  the request gets the result. Whoever listens to the channel learns that
  something happened to a sid.
- **The signal has to reach the right replica.** The app posts to one
  replica, the page holds its connection on another. A SignalR backplane
  does that; with a channel of your own, publish the sid on a bus all
  replicas listen to (Redis pub/sub, your message broker) and let each
  replica wake the connections it holds.

The [demo](examples/AspNetCoreDemo) does the same without SignalR: a
Server-Sent Events endpoint fed by `OnState`, through Redis pub/sub when
`REDIS_URL` is set (`Cluster.cs`). A hook that throws does not fail the
app's call, and the widget still asks `status` every 15 seconds as a
safety net.

### Behind several proxies

The app shows the user where the request came from, so the server needs
the browser's real IP. Each of your proxies appends the address it got the
call from to `X-Forwarded-For`. Behind one proxy the browser is the last
entry (the default). Behind two, for example an external balancer and then
a Kubernetes ingress, it is the second from the end: set
`TrustedProxies = 2`. Entries further to the left were sent by the client
and are not trusted.

If the application already runs `UseForwardedHeaders` (with `KnownProxies`
/ `KnownNetworks` and `ForwardLimit` set for your proxies), the middleware
has put the browser's address into `Connection.RemoteIpAddress`: set
`TrustProxy = false` so that the header is not read a second time.

### A server of your own

If you implement the protocol yourself instead of using these packages
(another language, your own request model), the cryptography is the easy
part. These are the properties the packages keep and a custom server has
to keep too:

1. **The sid is random and one-time.** At least 128 bits from a
   cryptographic generator, a new one for every `init`. Do not reuse an id
   you already have (an order or payment number): the sid is in the QR and
   in the link, and whoever knows it can start the exchange from their own
   phone. A repeated `init` for the same payment issues a new sid.
2. **The values go to the page that asked, once.** Bind the request to the
   page session at `init` and hand the record only to that session; then
   wipe it. Knowing the sid alone must not be enough to read the values.
3. **A push channel carries a signal, not the data.** If the page learns
   about the result over a websocket, send "the request changed" and let
   the page fetch the values with its session. A subscription by sid or by
   an order number is not an authorization.
4. **One phone per request, a limited number of code attempts.** The first
   `sk-data-request` (or `sk-login`) takes the sid, a second one gets
   `409 in-progress`. After 5 wrong codes the request is dropped. On
   several replicas both checks must be atomic in the shared store.
5. **Check every envelope.** `meta.data.target` is your site, `v` is 1,
   the data envelope comes from the same sender address as the request
   envelope, the kind is the one you asked for, and only the keys you
   asked for are taken from the values.
6. **Say what the data is for.** Put the lines about the request (the
   shop, the amount, the order) into `items` of the challenge, from your
   own data about the order and never from what the page sent. See
   ["What the data is for"](#what-the-data-is-for).
7. **Do not keep the values.** In memory until the hand-over, or encrypted
   in the shared store with a short lifetime; never in logs.
8. **A stand runs in the test mode.** `mode=test` in the link makes the
   app send masked values, see ["Test mode"](#test-mode).

## Development

```bash
dotnet test                                   # 316 tests: app vectors, protocol, stores, HTTP (12 of them need REDIS_URL)
dotnet run --project examples/AspNetCoreDemo  # http://localhost:5000, random mnemonic
DEMO_FAKE_PHONE=1 dotnet run --project examples/AspNetCoreDemo   # plus POST /demo/phone?sid=…, /demo/phone/data?sid=… and /demo/phone/save?sid=…
SK_SITE=example.com/my_application SK_PATH_BASE=/my_application dotnet run --project examples/AspNetCoreDemo   # below the root of the host
SK_TEST_MODE=1 dotnet run --project examples/AspNetCoreDemo   # data requests in the test mode: masked values
node tools/cross-check/phone.mjs http://localhost:5000 [/my_application]   # the Node core as the app against the running demo
# two replicas on one Redis: the page talks to the first, the "app" posts to the second
REDIS_URL=redis://127.0.0.1:6379 SK_SERVER_MNEMONIC="…" ASPNETCORE_URLS=http://127.0.0.1:5000 dotnet run --project examples/AspNetCoreDemo
REDIS_URL=redis://127.0.0.1:6379 SK_SERVER_MNEMONIC="…" ASPNETCORE_URLS=http://127.0.0.1:5001 dotnet run --project examples/AspNetCoreDemo
node tools/cross-check/phone.mjs http://127.0.0.1:5000 "" http://127.0.0.1:5001
REDIS_URL=redis://127.0.0.1:6379 dotnet test  # the same tests plus the Redis stores against a live Redis (skipped without it)
node tools/cross-check/packets.mjs            # the save packets of the fixtures through checkSavePacket of the Node core
scripts/sync_fixtures.sh [path to secret_keeper]   # refresh the fixtures from the app's repository
dotnet pack -c Release -o ./artifacts
```

Test vectors: `tests/Paymastech.SkLogin.Tests/Fixtures/test_vectors.json`
(generator `secret_keeper/tools/test_vectors`) and `app_fixtures.json`
(envelopes recorded by the app itself), both with a `save` section:
packets the app accepts and refuses, and the envelopes of a whole save
exchange. `scripts/sync_fixtures.sh` copies the parts the tests use from a
checkout of the app's repository and writes the commit they come from to
`SYNCED_FROM`; run it when the protocol changes. The same script copies
`save_edge_packets.json`, the app's list of packets at the edges of the
rules, where Dart, JavaScript and .NET read one rule differently: `error`
is the answer of the app, `net` the refusal of this library where it is
stricter than the app, `node` the same for the Node library. The app, the
Node library and this one run the same file in their tests.

Compatibility with the Node core is checked with a live run,
`tools/cross-check/phone.mjs`: a "phone" built on
`@paymastech/sk-login-core` completes a sign-in, a card request and both
branches of saving to the vault against the running demo (it checks the
packet it receives with the Node core's own `checkSavePacket`), at the
root of the host and below it, on one replica and across two, and checks
that the page is signalled (needs a built checkout of the Node repository
next to this one, or `SK_LOGIN_CORE`).

## License

MIT.

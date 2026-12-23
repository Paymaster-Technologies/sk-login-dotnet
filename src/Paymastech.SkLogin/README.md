# Paymastech.SkLogin

Server side of sign-in with Secret Keeper, of data requests from its
vault and of saving records to it (a draft), without any web framework dependency (`net7.0`, `net8.0`): envelope
cryptography (X25519, XChaCha20-Poly1305, HKDF, BIP-39, bech32 on
BouncyCastle), requests keyed by sid, a challenge with a 6-digit code and
browser context, code verification, the admission decision, and the
request stores.

Several replicas need a shared request store: `Store` of both classes
takes any `ISidStore` (`GetAsync`, `SetAsync(entry, ttl, expectedRev?)`,
`DeleteAsync(sid, expectedRev?)`, both conditional on the revision and
atomic); `Paymastech.SkLogin.Redis` is a ready one. `OnState` of both
classes reports every stored change of a request, to signal the page
instead of polling. `EntrySeal` encrypts an entry for a store outside the
process with a key derived from the server identity. See "Running in a
cluster" in the repository README.

Ready-made adapter: `Paymastech.SkLogin.AspNetCore`. For another host, write
an adapter on top of this package:

```csharp
var sk = new SkLogin<User>(new SkLoginOptions<User>
{
    Identity = Identity.FromMnemonic(Environment.GetEnvironmentVariable("SK_SERVER_MNEMONIC")!),
    Site = "api.example.com",   // your public host, or host/path for an application below its root: the QR carries it with the server address, the app posts to https://<site>/sk/login
    Access = async address => await users.Has(address) ? AccessDecision<User>.Granted(await users.Get(address)) : AccessDecision<User>.Denied("unknown"),
    // or, instead of Access, the decision with the request at hand (its sid and the browser context):
    // AccessByRequest = async (address, request) => ...
});

// POST init (browser): QR and sid; init.ExpiresInMs is the time left by the server clock
var init = await sk.InitAsync(Context.FromHeaders(name => headers[name], remoteIp));

// POST /sk/login (phone, text/plain)
try
{
    var reply = await sk.HandleEnvelopeAsync(bodyText, Messages.LangFromAcceptLanguage(acceptLanguage));
    // Challenge -> respond with reply.Armored as text/plain; CodeAccepted -> { sent: true }; Cancelled -> 204
}
catch (LoginException e) { /* e.Status, e.Code, e.Message -> { error, message } */ }

// GET status (browser)
var poll = await sk.PollAsync(sid);            // poll.State == "authenticated" -> session for poll.User

// POST code (browser, manual entry)
var user = await sk.SubmitCodeAsync(sid, code); // LoginException on a wrong code or refusal
```

Data requests (a card, a login or personal data from the user's vault for
a form) are `SkDataRequest` with the same identity and site:

```csharp
var data = new SkDataRequest(new SkDataRequestOptions { Identity = identity, Site = "api.example.com" });

// POST request/init (page with a session): QR and sid; owner is a key of the page session
var owner = SkDataRequest.OwnerKey(sessionToken);
var init = await data.InitAsync(Kinds.CardDetails, owner, ctx, fields: new[] { "holder", "pan", "exp" });
// what the data is for: lines for the consent screen of the app, shown as they are before the browser context
// var init = await data.InitAsync(Kinds.CardDetails, owner, ctx, items: new[] { new ContextItem("Amount", "100.00 USD") });

// POST /sk/request (phone, text/plain)
var reply = await data.HandleEnvelopeAsync(bodyText, lang);
// Challenge -> respond with reply.Armored as text/plain; Filled and Cancelled -> 204

// GET request/status (page): the values are returned once, to the owner only
var poll = await data.PollAsync(sid, owner);    // poll.State == "filled" -> poll.Values
```

On a staging environment set `TestMode = true` in the options: the link
carries `mode=test`, the app sends the values partly masked, and
`poll.Masked` tells the page that they are not real data.

A record the site gave to the vault under its own type can be asked back
(a draft of protocol § 4.6 that may still change; it needs a Secret
Keeper build that knows it): the kind of the request is that type,
`data.InitAsync("shop.example:gift-card", owner, ctx)`, optionally with
`fields` as the keys of the fields wanted. The app answers with a packet
of that one record; `poll.Record` is the record, `poll.Values` its values
by key. `Kinds.RequestSet(kind, asked)` tells whether a kind and a list of
fields sent by a page make a request.

Saving to the vault (protocol § 4.8, a draft that may still change; it
needs a Secret Keeper build that knows the exchange) is `SkSave`: the
site hands records to the person, the app stores them.

```csharp
var save = new SkSave(new SkSaveOptions { Identity = identity, Site = "api.example.com" });

// POST save/init (page with a session). address: the sk1… address the person signed in with;
// with it only that profile gets the records, without it the page must show the code and ask.
var init = await save.InitAsync(records, owner, ctx, address: user.SkAddress);   // SavePacketException: the app would refuse the records

// POST /sk/save (phone, text/plain)
var reply = await save.HandleEnvelopeAsync(bodyText, lang);
// Challenge and Packet -> respond with reply.Armored as text/plain; Waiting -> 202; Saved and Cancelled -> 204

// GET save/status (page), and the answer of the page when the state is "waiting" (poll.Code to show)
var poll = await save.PollAsync(sid, owner);
await save.ApproveAsync(sid, owner);    // "Hand over"; DeclineAsync for "Decline"
```

`SavePacket.Check(text, site)` is the check of a packet by the rules of
the app, `SavePacket.Text(records, site)` the packet of your records.

Protocol, API and how the app finds your server: [repository README](https://github.com/Paymaster-Technologies/sk-login-dotnet#readme).

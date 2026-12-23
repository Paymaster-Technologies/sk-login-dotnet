# AspNetCoreDemo

Minimal ASP.NET Core application with `AddSkLogin`/`MapSkLogin` and the widget:
a page with a "Sign in" button, a cookie session, a card form filled from
the vault, three buttons that hand records to the vault (protocol § 4.8, a
draft), three that ask such a record back (protocol § 4.6, the service's
own type, a draft), `GET /me`, `GET /logout`.

Saving to the vault has two branches. Signed in through Secret Keeper, the
records go to the address of the session without a question on the page.
Not signed in, the page shows the code of the app and asks "Hand over" or
"Decline". The sample records are in `SaveSamples.cs`: a password (a type
the app knows) and two types of the site's own, a gift card and recovery
codes.

The way back is a data request whose `kind` is the site's own type
(`<host>:gift-card`): the app offers only the records this site saved
under this type and answers with a packet of that one record; the page
shows it as it came. "Only its code" asks for one field by its `key`.

The page does not poll: `OnState` of the service feeds a Server-Sent Events
stream (`GET /api/sk-events?sid=…`) and the widget asks `status` on its
signals (`subscribe` of the transport, see `wwwroot/index.html`).

```bash
dotnet run --project examples/AspNetCoreDemo                 # random mnemonic, http://localhost:5000
dotnet run --project examples/AspNetCoreDemo -- --mnemonic   # print a new mnemonic
SK_SERVER_MNEMONIC="…" SK_SITE=login.example.com dotnet run --project examples/AspNetCoreDemo   # your public host in the QR
```

`SK_SITE` is the host the app will post to (`https://<host>/sk/login`);
the default `demo.example` is a placeholder for the phone emulation below.

Phone emulation for development without the app:

```bash
DEMO_FAKE_PHONE=1 dotnet run --project examples/AspNetCoreDemo
# open the popup, take the sid from the "Sign in with the app" link, then
curl -X POST 'http://localhost:5000/demo/phone?sid=…'           # request + code: signed in immediately
curl -X POST 'http://localhost:5000/demo/phone?sid=…&show=1'    # request only, code in the response (for manual entry)
curl -X POST 'http://localhost:5000/demo/phone?sid=…&cancel=1'  # request + cancel
# a save: press one of the "Save to the vault" buttons, take the sid from the link, then
curl -X POST 'http://localhost:5000/demo/phone/save?sid=…'           # takes the records; not signed in, it waits up to a minute for "Hand over" on the page
curl -X POST 'http://localhost:5000/demo/phone/save?sid=…&cancel=1'  # takes the records and declines in the app
# a record back: press "The gift card back", take the sid and the kind from the link, then
curl -X POST 'http://localhost:5000/demo/phone/data?sid=…&kind=demo.example:gift-card'              # the whole record
curl -X POST 'http://localhost:5000/demo/phone/data?sid=…&kind=demo.example:gift-card&fields=code'  # for "Only its code"
```

The reply of `/demo/phone/save` names the records (type, title, number of
fields), never their values.

Several replicas on one Redis (the requests in `Paymastech.SkLogin.Redis`,
the demo sessions and the signals of the event stream through the same
Redis, see `Cluster.cs`). The page may talk to one process and the app to
another:

```bash
export REDIS_URL=redis://127.0.0.1:6379 SK_SERVER_MNEMONIC="…" DEMO_FAKE_PHONE=1
ASPNETCORE_URLS=http://127.0.0.1:5000 dotnet run --project examples/AspNetCoreDemo &
ASPNETCORE_URLS=http://127.0.0.1:5001 dotnet run --project examples/AspNetCoreDemo &
# open http://127.0.0.1:5000, take the sid from the link, and let the "phone" post to the other replica
curl -X POST 'http://127.0.0.1:5001/demo/phone?sid=…'
```

`wwwroot/sk-login-widget.js` is the built `@paymastech/sk-login-widget`
(`sk-login-widget.global.js`, 0.12.0-beta.1, the file of the package in the
release `v0.12.0-beta.1`) from
[Paymaster-Technologies/sk-login](https://github.com/Paymaster-Technologies/sk-login).

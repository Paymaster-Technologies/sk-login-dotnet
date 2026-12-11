# AspNetCoreDemo

Minimal ASP.NET Core application with `AddSkLogin`/`MapSkLogin` and the widget:
a page with a "Sign in" button, a cookie session, a card form filled from
the vault, `GET /me`, `GET /logout`.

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
```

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
(`sk-login-widget.global.js`, 0.9.0) from
[Paymaster-Technologies/sk-login](https://github.com/Paymaster-Technologies/sk-login).

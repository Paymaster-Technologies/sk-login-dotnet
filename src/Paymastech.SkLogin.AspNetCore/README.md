# Paymastech.SkLogin.AspNetCore

Sign in with Secret Keeper for ASP.NET Core (`net7.0`, `net8.0`). `AddSkLogin`
registers the service, `MapSkLogin` mounts `POST /sk/login`,
`POST /sk/request` and `POST /sk/save` for the Secret Keeper app (the app
derives them from the site in the QR) and the `init`, `status`, `code`,
`target`, `request/init`, `request/status` and `save/*` endpoints for the
browser widget under a prefix (`/api/sk` by default).

```csharp
builder.Services.AddSkLogin<User>(o =>
{
    o.Mnemonic = builder.Configuration["SK_SERVER_MNEMONIC"];
    o.Target = new SkLoginTarget
    {
        Site = "api.example.com",            // your public host: goes into the QR with the server address
                                             // "example.com/my_application" for an application below the root of its host
    };
    o.Access = async address =>
    {
        var user = await users.FindByAddressAsync(address);
        return user is null ? AccessDecision<User>.Denied("unknown-address") : AccessDecision<User>.Granted(user);
    };
    o.OnAuthenticated = async (user, http) =>
    {
        await http.SignInAsync(principalFor(user));
        return new { userId = user.Id };
    };
    // Optional: data requests (a card, a login, personal data from the user's vault for a form).
    o.DataRequest = new SkDataRequestServiceOptions
    {
        Owner = http => ValueTask.FromResult(
            http.Request.Cookies.TryGetValue("session", out var token) ? SkDataRequest.OwnerKey(token) : null),
    };
    // Optional, a draft (protocol § 4.8): saving records to the user's vault.
    // o.Save = new SkSaveServiceOptions { Owner = ..., Offer = (http, payload) => ... };
});

app.MapSkLogin<User>("/api/sk");
```

Browser side: the `@paymastech/sk-login-widget` widget (npm, or a single JS
file with no framework) from [Paymaster-Technologies/sk-login](https://github.com/Paymaster-Technologies/sk-login).

Full description of options, HTTP API, error codes, data requests, saving to the vault (a draft), how the
app finds your server (a site with a path included) and running in a
cluster (a shared request store, `Paymastech.SkLogin.Redis`, events
instead of polling with `OnState`, the browser IP behind several proxies): [repository README](https://github.com/Paymaster-Technologies/sk-login-dotnet#readme).

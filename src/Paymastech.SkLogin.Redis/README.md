# Paymastech.SkLogin.Redis

Request stores in Redis for [Paymastech.SkLogin](https://github.com/Paymaster-Technologies/sk-login-dotnet): what a service on several replicas needs. The page and the phone are different clients and reach different replicas, so the requests cannot live in the memory of one process.

```csharp
var redis = await ConnectionMultiplexer.ConnectAsync(builder.Configuration["Redis"]!);
var identity = Identity.FromMnemonic(builder.Configuration["Sk:Mnemonic"]!);

builder.Services.AddSkLogin<AppUser>(options =>
{
    options.Identity = identity;
    options.Target = new SkLoginTarget { Site = "example.com" };
    options.Store = new RedisPendingStore<AppUser>(redis.GetDatabase(), identity);
    options.DataRequest = new SkDataRequestServiceOptions
    {
        Store = new RedisDataRequestStore(redis.GetDatabase(), identity),
    };
    // Saving to the vault (a draft): options.Save.Store = new RedisSaveStore(redis.GetDatabase(), identity)
});
```

- Writes are atomic by revision (one Lua script each): the code attempt limit and "the result is handed over once" hold on any number of replicas.
- An entry is encrypted with a key derived from the server seed phrase. Redis sees the sid, the revision and the time to live, not the code, not the values the user sent and not the records a save request holds until the app takes them. All replicas must be started with the same seed phrase.
- The lifetime of a key is set by the core; nothing is left in Redis after the page picks the result up.
- The admitted user (`TUser`) is stored with the request until the page picks the session up: it must survive System.Text.Json.

See "Running in a cluster" in the repository README.

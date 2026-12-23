# MultiTenantAuth.Client

Zero-dependency `net10.0` C# client library for `MultiTenantAuth.Api`.

## Features
- Covers all API endpoints: `login`, `refresh`, `logout`, `logout-all`, `/.well-known/jwks.json`, and `/healthz`.
- Supports **body mode** (default; native/desktop/CLI/server-to-server) and **cookie mode** (`__Secure-rt` cookie with automatic `X-Requested-With` and `Origin` CSRF headers and empty-body POSTs).
- **Thread-safe refresh serialization** (`SemaphoreSlim`) to prevent concurrent refreshes from triggering reuse detection and revoking the session family.
- Handles `409 retry_shortly` with `Retry-After` honoring (safely avoids blindly replaying stale body-mode tokens).
- Includes `ITokenStore` (`InMemoryTokenStore` default) and `BearerAuthHandler` (`DelegatingHandler`) for downstream resource-server `HttpClient`s.

## Quick Start (Body Mode — Recommended for C# Apps)

```csharp
using MultiTenantAuth.Client;

using var http = new HttpClient();
using var auth = new MultiTenantAuthClient(http, new MultiTenantAuthClientOptions
{
    BaseAddress = new Uri("https://localhost:53794"),
    UseBodyRefreshToken = true
});

var login = await auth.LoginAsync("admin@demo.test", "Dev-Passw0rd!2026");
if (!login.Succeeded)
{
    Console.WriteLine($"Login failed: {login.Error} ({login.StatusCode})");
    return;
}

// Automatically returns cached token or refreshes when close to expiry.
var token = await auth.GetValidAccessTokenAsync();
var jwks = await auth.GetJwksAsync();
var health = await auth.CheckHealthAsync();

await auth.LogoutAllAsync();
```

## Cookie Mode (`__Secure-rt`)

```csharp
using System.Net;
using MultiTenantAuth.Client;

using var handler = new HttpClientHandler { CookieContainer = new CookieContainer() };
using var http = new HttpClient(handler);
using var auth = new MultiTenantAuthClient(http, new MultiTenantAuthClientOptions
{
    BaseAddress = new Uri("https://acme.example.com"),
    UseBodyRefreshToken = false
    // Origin defaults to BaseAddress authority (https://acme.example.com)
});

await auth.LoginAsync("user@acme.example.com", "Strong-Passw0rd!");
await auth.RefreshAsync(); // sends empty POST + X-Requested-With + Origin
await auth.LogoutAsync();
```

## Calling Downstream APIs with `BearerAuthHandler`

```csharp
using MultiTenantAuth.Client;

using var apiHttp = new HttpClient(new BearerAuthHandler(auth)
{
    InnerHandler = new HttpClientHandler()
})
{
    BaseAddress = new Uri("https://acme.example.com")
};

var res = await apiHttp.GetAsync("/api/salaries");
```

> **Note:** On `401 Unauthorized`, `BearerAuthHandler` refreshes once and retries only when the request has no body or a known `Content-Length` ≤ 1 MiB. Do not attach `BearerAuthHandler` to the `HttpClient` passed into `MultiTenantAuthClient`.

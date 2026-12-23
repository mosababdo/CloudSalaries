namespace MultiTenantAuth.Client;

/// <summary>Configuration options for <see cref="MultiTenantAuthClient"/>.</summary>
public sealed class MultiTenantAuthClientOptions
{
    /// <summary>
    /// Base URL of the tenant host (for example, <c>https://acme.example.com</c> or <c>https://localhost:53794</c>).
    /// If the provided <see cref="HttpClient.BaseAddress"/> is already set, it is used as fallback.
    /// </summary>
    public Uri? BaseAddress { get; init; }

    /// <summary>
    /// When <see langword="true"/> (recommended for native, desktop, CLI, and server-to-server clients),
    /// refresh tokens are returned in the JSON response body and managed via <see cref="ITokenStore"/>.
    /// When <see langword="false"/>, the server stores the refresh token in the <c>__Secure-rt</c> cookie
    /// (requires an <see cref="HttpClient"/> configured with a <see cref="System.Net.CookieContainer"/>).
    /// </summary>
    public bool UseBodyRefreshToken { get; init; } = true;

    /// <summary>
    /// Origin header sent in cookie mode to satisfy the server's CSRF origin check.
    /// Defaults to the authority of <see cref="BaseAddress"/> (same-origin) when omitted.
    /// </summary>
    public string? Origin { get; init; }

    /// <summary>Value sent in the <c>X-Requested-With</c> header during cookie-mode requests.</summary>
    public string RequestedWithHeaderValue { get; init; } = "MultiTenantAuth.Client";

    /// <summary>Maximum retries when the server responds with <c>409 retry_shortly</c>.</summary>
    public int MaxRetryShortlyAttempts { get; init; } = 3;

    /// <summary>How long before access-token expiry <see cref="IMultiTenantAuthClient.GetValidAccessTokenAsync"/> refreshes proactively.</summary>
    public TimeSpan RefreshSkew { get; init; } = TimeSpan.FromSeconds(30);
}

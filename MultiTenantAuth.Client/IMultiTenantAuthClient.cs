namespace MultiTenantAuth.Client;

/// <summary>Client interface for interacting with <c>MultiTenantAuth.Api</c>.</summary>
public interface IMultiTenantAuthClient
{
    /// <summary>Authenticates a user with email and password and stores the resulting session.</summary>
    Task<AuthClientResult<TokenSession>> LoginAsync(string email, string password, CancellationToken ct = default);

    /// <summary>
    /// Rotates the refresh token and updates the token store.
    /// Concurrent calls without an explicit <paramref name="refreshToken"/> are serialized to prevent false reuse detection.
    /// </summary>
    Task<AuthClientResult<TokenSession>> RefreshAsync(string? refreshToken = null, CancellationToken ct = default);

    /// <summary>
    /// Returns a valid access token from the store, proactively refreshing when within
    /// <see cref="MultiTenantAuthClientOptions.RefreshSkew"/> of expiration.
    /// </summary>
    Task<AuthClientResult<string>> GetValidAccessTokenAsync(CancellationToken ct = default);

    /// <summary>Revokes the refresh token's session family and clears stored tokens when logging out the current session.</summary>
    Task<AuthClientResult> LogoutAsync(string? refreshToken = null, CancellationToken ct = default);

    /// <summary>Revokes all active sessions for the authenticated user via Bearer token and clears stored tokens.</summary>
    Task<AuthClientResult> LogoutAllAsync(string? accessToken = null, CancellationToken ct = default);

    /// <summary>Fetches public RSA verification keys from <c>GET /.well-known/jwks.json</c>.</summary>
    Task<AuthClientResult<JwksDocument>> GetJwksAsync(CancellationToken ct = default);

    /// <summary>Calls <c>GET /healthz</c> and reports whether the service returned a success status code.</summary>
    Task<HealthStatus> CheckHealthAsync(CancellationToken ct = default);
}

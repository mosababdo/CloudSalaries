namespace MultiTenantAuth.Client;

/// <summary>Normalized outcome categories returned by <see cref="IMultiTenantAuthClient"/>.</summary>
public enum AuthClientError
{
    None,
    InvalidCredentials,
    LockedOut,
    CsrfRejected,
    InvalidToken,
    RetryShortly,
    BadRequest,
    UnsupportedMediaType,
    RateLimited,
    Unauthorized,
    HttpError
}

/// <summary>Current authentication session tokens and expiration timestamps.</summary>
public sealed record TokenSession(
    string TokenType,
    string AccessToken,
    DateTimeOffset AccessExpiresAt,
    string? RefreshToken = null,
    DateTimeOffset? RefreshExpiresAt = null)
{
    public bool IsAccessTokenExpiring(DateTimeOffset nowUtc, TimeSpan skew) =>
        string.IsNullOrEmpty(AccessToken) || nowUtc + skew >= AccessExpiresAt;

    public bool IsRefreshTokenExpired(DateTimeOffset nowUtc) =>
        RefreshExpiresAt is { } exp && nowUtc >= exp;
}

/// <summary>Operation result without a payload.</summary>
public sealed record AuthClientResult(
    AuthClientError Error,
    int StatusCode,
    string? ErrorCode = null,
    TimeSpan? RetryAfter = null,
    string? Message = null)
{
    public bool Succeeded => Error == AuthClientError.None;

    public static AuthClientResult Ok(int statusCode = 204) => new(AuthClientError.None, statusCode);
}

/// <summary>Operation result carrying a typed payload.</summary>
public sealed record AuthClientResult<T>(
    AuthClientError Error,
    int StatusCode,
    T? Value = default,
    string? ErrorCode = null,
    TimeSpan? RetryAfter = null,
    string? Message = null)
{
    public bool Succeeded => Error == AuthClientError.None;

    public static AuthClientResult<T> Ok(T value, int statusCode = 200) =>
        new(AuthClientError.None, statusCode, value);
}

/// <summary>Response model for <c>GET /.well-known/jwks.json</c>.</summary>
public sealed record JwksDocument(IReadOnlyList<JwkKey> Keys);

/// <summary>Single RSA public key entry from <c>/.well-known/jwks.json</c>.</summary>
public sealed record JwkKey(string Kty, string Use, string Alg, string Kid, string N, string E);

/// <summary>Response model for <c>GET /healthz</c>.</summary>
public sealed record HealthStatus(bool IsHealthy, int StatusCode, string Body);

namespace MultiTenantAuth.Api.Auth;

public enum AuthError { None, InvalidCredentials, LockedOut, InvalidToken, ReuseDetected, RetryShortly }

public sealed record AuthResult(
    AuthError Error,
    string? AccessToken = null,
    string? RefreshToken = null,
    DateTime? RefreshExpiresAt = null,
    int ExpiresIn = 0)
{
    public bool Succeeded => Error == AuthError.None;
}

public sealed record ClientInfo(string? UserAgent, byte[]? Ip);

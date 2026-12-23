namespace MultiTenantAuth.Client;

/// <summary>
/// Persistence abstraction for authentication tokens.
/// Native apps can back this with Keychain, Keystore, or DPAPI; server/CLI apps can use <see cref="InMemoryTokenStore"/>.
/// </summary>
public interface ITokenStore
{
    Task<TokenSession?> GetAsync(CancellationToken ct = default);
    Task SetAsync(TokenSession session, CancellationToken ct = default);
    Task ClearAsync(CancellationToken ct = default);
}

/// <summary>Thread-safe in-memory implementation of <see cref="ITokenStore"/>.</summary>
public sealed class InMemoryTokenStore : ITokenStore
{
    private TokenSession? _session;

    public Task<TokenSession?> GetAsync(CancellationToken ct = default) =>
        Task.FromResult(Volatile.Read(ref _session));

    public Task SetAsync(TokenSession session, CancellationToken ct = default)
    {
        ArgumentNullException.ThrowIfNull(session);
        Volatile.Write(ref _session, session);
        return Task.CompletedTask;
    }

    public Task ClearAsync(CancellationToken ct = default)
    {
        Volatile.Write(ref _session, null);
        return Task.CompletedTask;
    }
}

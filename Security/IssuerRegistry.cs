using System.Collections.Frozen;
using Microsoft.EntityFrameworkCore;
using Microsoft.Extensions.Options;
using Microsoft.IdentityModel.Tokens;
using MultiTenantAuth.Api.Data;
using MultiTenantAuth.Api.Options;

namespace MultiTenantAuth.Api.Security;

/// <summary>
/// Synchronous in-memory view of trusted issuers for JWT validation (the validation delegates are sync).
/// Trusts the local issuer, plus tenants' own IdPs (tenant_auth_configs) whose JWKS are fetched through the
/// SSRF-hardened <see cref="JwksFetcher"/>. A failed fetch keeps the previous keys for that issuer.
/// </summary>
public sealed class IssuerRegistry(
    IOptions<TokenOptions> tokenOptions,
    IOptions<ExternalIdpOptions> idpOptions,
    SigningKeyProvider local,
    JwksFetcher fetcher,
    IServiceScopeFactory scopes,
    ILogger<IssuerRegistry> log) : BackgroundService
{
    private sealed record External(Guid TenantId, JsonWebKeySet Keys);

    private volatile FrozenDictionary<string, External> _external = FrozenDictionary<string, External>.Empty;

    private string LocalIssuer => tokenOptions.Value.Issuer;

    public bool IsKnown(string? issuer) =>
        issuer is not null && (issuer == LocalIssuer || _external.ContainsKey(issuer));

    /// <summary>Keys for signature validation. The kid must match exactly; there is no "try every key" fallback.</summary>
    public IEnumerable<SecurityKey> GetKeys(string? issuer, string? kid)
    {
        if (issuer == LocalIssuer)
            return local.FindByKid(kid) is { } k ? [k] : [];

        if (issuer is null || !_external.TryGetValue(issuer, out var ext)) return [];
        var rsaKeys = ext.Keys.Keys.Where(k => k.Kty == "RSA" && (k.Use is null or "sig")).ToList();
        if (!string.IsNullOrEmpty(kid)) return rsaKeys.Where(k => k.KeyId == kid);
        // No kid in the token: only acceptable when the IdP publishes exactly one signing key.
        return rsaKeys.Count == 1 ? rsaKeys : [];
    }

    /// <summary>The only tenant an external issuer may mint tokens for. Null for the local issuer.</summary>
    public Guid? TenantFor(string issuer) =>
        _external.TryGetValue(issuer, out var ext) ? ext.TenantId : null;

    protected override async Task ExecuteAsync(CancellationToken ct)
    {
        var o = idpOptions.Value;
        if (!o.Enabled) return;

        try
        {
            using var timer = new PeriodicTimer(TimeSpan.FromMinutes(Math.Max(1, o.RefreshMinutes)));
            do
            {
                try { await RefreshAsync(ct); }
                catch (Exception ex) when (ex is not OperationCanceledException)
                {
                    log.LogError(ex, "Issuer registry refresh failed; keeping previous snapshot");
                }
            } while (await timer.WaitForNextTickAsync(ct));
        }
        catch (OperationCanceledException) when (ct.IsCancellationRequested) { }
    }

    private async Task RefreshAsync(CancellationToken ct)
    {
        var o = idpOptions.Value;
        await using var scope = scopes.CreateAsyncScope();
        var db = scope.ServiceProvider.GetRequiredService<AppDbContext>();

        var configs = await db.TenantAuthConfigs.AsNoTracking()
            .Join(db.Tenants.Where(t => t.IsActive), c => c.TenantId, t => t.Id, (c, _) => c)
            .ToListAsync(ct);

        var previous = _external;
        var next = new Dictionary<string, External>();

        foreach (var c in configs)
        {
            if (c.Issuer == LocalIssuer) { log.LogError("Tenant {Tenant} tries to claim the local issuer", c.TenantId); continue; }
            if (!Uri.TryCreate(c.Issuer, UriKind.Absolute, out var iss) || iss.Scheme != Uri.UriSchemeHttps)
            { log.LogWarning("Tenant {Tenant}: issuer must be an https URL", c.TenantId); continue; }
            if (next.ContainsKey(c.Issuer)) continue; // unique index prevents this; belt and braces

            try
            {
                var json = await fetcher.FetchAsync(c.JwksUri ?? "", ct); // validates URL, address, size, redirects
                var set = new JsonWebKeySet(json);
                if (set.Keys.Count is 0 || set.Keys.Count > o.MaxKeys)
                    throw new InvalidOperationException($"JWKS has {set.Keys.Count} keys (allowed 1-{o.MaxKeys})");
                next[c.Issuer] = new External(c.TenantId, set);
            }
            catch (Exception ex) when (ex is not OperationCanceledException)
            {
                log.LogWarning(ex, "JWKS fetch failed for tenant {Tenant}; keeping previous keys if any", c.TenantId);
                if (previous.TryGetValue(c.Issuer, out var old)) next[c.Issuer] = old;
            }
        }
        _external = next.ToFrozenDictionary();
    }
}

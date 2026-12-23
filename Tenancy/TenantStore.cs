using Microsoft.EntityFrameworkCore;
using Microsoft.Extensions.Caching.Memory;
using Microsoft.Extensions.Options;
using MultiTenantAuth.Api.Data;
using MultiTenantAuth.Api.Options;

namespace MultiTenantAuth.Api.Tenancy;

public sealed record TenantInfo(Guid Id, string Slug, bool IsActive);

public interface ITenantStore
{
    Task<TenantInfo?> FindBySlugAsync(string slug, CancellationToken ct);
    Task<TenantInfo?> FindByIdAsync(Guid id, CancellationToken ct);
}

/// <summary>
/// Singleton, short-lived cache. Misses are cached too (briefly) so unknown slugs cannot hammer the database.
/// </summary>
public sealed class TenantStore(IServiceScopeFactory scopes, IMemoryCache cache, IOptions<TenantOptions> options)
    : ITenantStore
{
    private static readonly TimeSpan MissTtl = TimeSpan.FromSeconds(10);

    public Task<TenantInfo?> FindBySlugAsync(string slug, CancellationToken ct)
    {
        slug = slug.ToLowerInvariant();
        return Cached($"tenant:slug:{slug}", db => db.Tenants.AsNoTracking().Where(t => t.Slug == slug), ct);
    }

    public Task<TenantInfo?> FindByIdAsync(Guid id, CancellationToken ct) =>
        Cached($"tenant:id:{id:N}", db => db.Tenants.AsNoTracking().Where(t => t.Id == id), ct);

    private async Task<TenantInfo?> Cached(string key,
        Func<AppDbContext, IQueryable<Domain.Tenant>> query, CancellationToken ct)
    {
        if (cache.TryGetValue(key, out TenantInfo? hit)) return hit;

        await using var scope = scopes.CreateAsyncScope();
        var db = scope.ServiceProvider.GetRequiredService<AppDbContext>();
        var found = await query(db)
            .Select(t => new TenantInfo(t.Id, t.Slug, t.IsActive))
            .FirstOrDefaultAsync(ct);

        cache.Set(key, found, found is null ? MissTtl : TimeSpan.FromSeconds(options.Value.CacheSeconds));
        return found;
    }
}

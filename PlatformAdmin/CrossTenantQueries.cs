using Microsoft.EntityFrameworkCore;
using MultiTenantAuth.Api.Data;

namespace MultiTenantAuth.Api.PlatformAdmin;

/// <summary>
/// The only code allowed to call IgnoreQueryFilters() (enforced by SourceRulesTests).
/// Rules: every method takes an explicit tenant id, filters on it BEFORE projecting, returns narrow DTOs
/// (never entities, hashes or tokens), and must only be exposed behind a platform-admin authorization policy.
/// </summary>
public sealed class CrossTenantQueries(AppDbContext db)
{
    public sealed record UserSummary(Guid Id, string? Email, DateTimeOffset? LockoutEnd);

    public async Task<IReadOnlyList<UserSummary>> ListUsersAsync(Guid tenantId, int skip, int take, CancellationToken ct)
    {
        if (tenantId == Guid.Empty) throw new ArgumentException("tenantId is required", nameof(tenantId));
        take = Math.Clamp(take, 1, 200);
        skip = Math.Max(0, skip);

        return await db.Users.IgnoreQueryFilters().AsNoTracking()
            .Where(u => u.TenantId == tenantId)
            .OrderBy(u => u.Id)
            .Skip(skip).Take(take)
            .Select(u => new UserSummary(u.Id, u.Email, u.LockoutEnd))
            .ToListAsync(ct);
    }
}

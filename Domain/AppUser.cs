using Microsoft.AspNetCore.Identity;
using MultiTenantAuth.Api.Tenancy;

namespace MultiTenantAuth.Api.Domain;

public sealed class AppUser : IdentityUser<Guid>, ITenantOwned
{
    public Guid TenantId { get; set; }
}

/// <summary>Roles are tenant-scoped: each tenant manages its own role names.</summary>
public sealed class AppRole : IdentityRole<Guid>, ITenantOwned
{
    public Guid TenantId { get; set; }
}

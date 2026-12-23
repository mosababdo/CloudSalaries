namespace MultiTenantAuth.Api.Tenancy;

public interface ITenantContext
{
    /// <summary>Throws when no tenant is resolved (query filters fail closed).</summary>
    Guid TenantId { get; }

    /// <summary>For write guards that must not throw outside a tenant scope (seeding, jobs).</summary>
    Guid? TenantIdOrNull { get; }
}

public sealed class TenantContext : ITenantContext
{
    private Guid? _id;
    public Guid TenantId => _id ?? throw new InvalidOperationException("No tenant resolved for this scope");
    public Guid? TenantIdOrNull => _id;
    public void Set(Guid id) => _id = id;
}

[AttributeUsage(AttributeTargets.Class | AttributeTargets.Method)]
public sealed class SkipTenantAttribute : Attribute;

/// <summary>Marks entities that belong to exactly one tenant.</summary>
public interface ITenantOwned { Guid TenantId { get; } }

namespace MultiTenantAuth.Api.Domain;

public sealed class Tenant
{
    public Guid Id { get; init; } = Guid.CreateVersion7();
    public string Slug { get; set; } = "";
    public string Name { get; set; } = "";
    public bool IsActive { get; set; } = true;
    public DateTime CreatedAt { get; init; } = DateTime.UtcNow;
}

/// <summary>Only for tenants that bring their own identity provider.</summary>
public sealed class TenantAuthConfig
{
    public Guid TenantId { get; init; }
    public string Issuer { get; set; } = "";
    public string? JwksUri { get; set; }
    public string? ClientSecretProtected { get; set; }
    public DateTime UpdatedAt { get; set; }
}

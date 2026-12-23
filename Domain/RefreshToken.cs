namespace MultiTenantAuth.Api.Domain;

public sealed class RefreshToken : MultiTenantAuth.Api.Tenancy.ITenantOwned
{
    public Guid Id { get; init; } = Guid.CreateVersion7();
    public Guid TenantId { get; init; }
    public Guid UserId { get; init; }
    public Guid FamilyId { get; init; }
    public byte[] TokenHash { get; init; } = [];
    public Guid? ParentId { get; init; }
    public DateTime CreatedAt { get; init; }
    public DateTime ExpiresAt { get; init; }
    public DateTime AbsoluteExpiresAt { get; init; }
    public DateTime? UsedAt { get; set; }
    public DateTime? RevokedAt { get; set; }
    public string? RevokeReason { get; set; }
    public string? UserAgent { get; init; }
    public byte[]? CreatedIp { get; init; }
}

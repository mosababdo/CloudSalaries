using Microsoft.AspNetCore.DataProtection;

namespace MultiTenantAuth.Api.Security;

/// <summary>
/// For secrets the server must read back (e.g. per-tenant IdP client secrets).
/// Never used for refresh tokens: the server only ever needs their digest.
/// </summary>
public sealed class TenantSecretProtector(IDataProtectionProvider provider)
{
    private IDataProtector For(Guid tenantId) =>
        provider.CreateProtector("tenant-secrets", tenantId.ToString("N")); // purpose isolates tenants

    public string Protect(Guid tenantId, string plaintext) => For(tenantId).Protect(plaintext);
    public string Unprotect(Guid tenantId, string protectedText) => For(tenantId).Unprotect(protectedText);
}

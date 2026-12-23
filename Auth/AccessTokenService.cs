using System.Security.Claims;
using Microsoft.Extensions.Options;
using Microsoft.IdentityModel.JsonWebTokens;
using Microsoft.IdentityModel.Tokens;
using MultiTenantAuth.Api.Domain;
using MultiTenantAuth.Api.Options;
using MultiTenantAuth.Api.Security;

namespace MultiTenantAuth.Api.Auth;

public sealed class AccessTokenService(IOptions<TokenOptions> options, SigningKeyProvider keys)
{
    private readonly JsonWebTokenHandler _handler = new();

    /// <summary>
    /// Fine-grained permissions stay out of the token and are loaded per request,
    /// so tokens stay small and permission changes take effect immediately.
    /// </summary>
    public string Create(AppUser user, IEnumerable<string> roles, DateTime nowUtc)
    {
        var o = options.Value;
        var claims = new List<Claim>
        {
            new("sub", user.Id.ToString()),
            new("jti", Guid.NewGuid().ToString()),
            new("tenant_id", user.TenantId.ToString())
        };
        claims.AddRange(roles.Select(r => new Claim("role", r)));

        return _handler.CreateToken(new SecurityTokenDescriptor
        {
            Issuer = o.Issuer,
            Audience = o.Audience,
            Subject = new ClaimsIdentity(claims),
            NotBefore = nowUtc,
            IssuedAt = nowUtc,
            Expires = nowUtc.AddMinutes(o.AccessMinutes),
            SigningCredentials = keys.Credentials
        });
    }
}

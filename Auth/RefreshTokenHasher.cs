using System.Buffers.Text;
using System.Security.Cryptography;
using System.Text;
using Microsoft.Extensions.Options;
using MultiTenantAuth.Api.Options;

namespace MultiTenantAuth.Api.Auth;

/// <summary>
/// Refresh tokens are 256-bit random values. The server keeps only an HMAC-SHA256 digest,
/// so a database leak alone does not yield usable tokens. The HMAC key lives outside the database.
/// </summary>
public sealed class RefreshTokenHasher(IOptions<TokenOptions> options)
{
    private readonly byte[] _key = Convert.FromBase64String(options.Value.RefreshHmacKey);

    public (string Raw, byte[] Hash) Create()
    {
        var raw = Base64Url.EncodeToString(RandomNumberGenerator.GetBytes(32));
        return (raw, Hash(raw));
    }

    public byte[] Hash(string raw) => HMACSHA256.HashData(_key, Encoding.UTF8.GetBytes(raw));
}

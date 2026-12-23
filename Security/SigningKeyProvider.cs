using System.Security.Cryptography;
using System.Security.Cryptography.X509Certificates;
using Microsoft.Extensions.Options;
using Microsoft.IdentityModel.Tokens;
using MultiTenantAuth.Api.Options;

namespace MultiTenantAuth.Api.Security;

/// <summary>
/// RS256 signing with a kid. One ACTIVE key signs; any number of VERIFICATION-ONLY public keys are published
/// and accepted too, which is what makes rotation seamless:
///   1. Add the new key's PUBLIC part to Tokens:Signing:VerificationOnlyPublicKeyPaths on every instance.
///      Wait until resource servers have refreshed JWKS (cache TTL).
///   2. Switch PfxPath/PemPath to the new key and move the old public key into VerificationOnlyPublicKeyPaths.
///   3. After AccessMinutes + clock skew + JWKS cache TTL, remove the old public key.
/// Refresh tokens are HMAC digests and are unaffected by signing-key rotation.
/// In Development an ephemeral key is generated when none is configured; tokens then die on restart.
/// </summary>
public sealed class SigningKeyProvider
{
    public SigningCredentials Credentials { get; }
    public RsaSecurityKey PublicKey { get; }
    public IReadOnlyList<RsaSecurityKey> VerificationKeys { get; }

    public SigningKeyProvider(IOptions<TokenOptions> options, IWebHostEnvironment env, ILogger<SigningKeyProvider> log)
    {
        var s = options.Value.Signing;
        RSA rsa;

        if (!string.IsNullOrEmpty(s.PfxPath))
        {
            var cert = X509CertificateLoader.LoadPkcs12FromFile(s.PfxPath, s.PfxPassword);
            rsa = cert.GetRSAPrivateKey() ?? throw new InvalidOperationException("PFX has no RSA private key");
        }
        else if (!string.IsNullOrEmpty(s.PemPath))
        {
            rsa = RSA.Create();
            rsa.ImportFromPem(File.ReadAllText(s.PemPath));
        }
        else if (env.IsDevelopment())
        {
            log.LogWarning("No signing key configured: using an ephemeral RSA key (Development only)");
            rsa = RSA.Create(2048);
        }
        else
        {
            throw new InvalidOperationException("Configure Tokens:Signing:PfxPath or Tokens:Signing:PemPath");
        }

        if (rsa.KeySize < 2048) throw new InvalidOperationException("RSA signing key must be at least 2048 bits");

        var pub = rsa.ExportParameters(false);
        var kid = ComputeKid(pub);
        Credentials = new SigningCredentials(new RsaSecurityKey(rsa) { KeyId = kid }, SecurityAlgorithms.RsaSha256);
        PublicKey = new RsaSecurityKey(pub) { KeyId = kid };

        var all = new List<RsaSecurityKey> { PublicKey };
        foreach (var path in s.VerificationOnlyPublicKeyPaths)
        {
            var extra = LoadPublic(path);
            if (all.Any(k => k.KeyId == extra.KeyId))
            {
                log.LogWarning("Verification-only key {Kid} duplicates a loaded key; ignored", extra.KeyId);
                continue;
            }
            all.Add(extra);
        }
        VerificationKeys = all;
        log.LogInformation("Signing with kid {Kid}; {Count} key(s) published for verification", kid, all.Count);
    }

    /// <summary>Exact kid match only. A token without a kid, or with an unknown kid, verifies against nothing.</summary>
    public RsaSecurityKey? FindByKid(string? kid) =>
        string.IsNullOrEmpty(kid) ? null : VerificationKeys.FirstOrDefault(k => k.KeyId == kid);

    public static string ComputeKid(RSAParameters p) =>
        Base64UrlEncoder.Encode(SHA256.HashData([.. p.Modulus!, .. p.Exponent!]))[..16];

    private static RsaSecurityKey LoadPublic(string path)
    {
        var text = File.ReadAllText(path);
        if (text.Contains("PRIVATE KEY", StringComparison.Ordinal))
            throw new InvalidOperationException($"{path}: verification-only files must contain a PUBLIC key only");

        RSAParameters p;
        if (text.Contains("BEGIN CERTIFICATE", StringComparison.Ordinal))
        {
            using var cert = X509Certificate2.CreateFromPem(text);
            using var r = cert.GetRSAPublicKey() ?? throw new InvalidOperationException($"{path}: no RSA public key");
            p = r.ExportParameters(false);
        }
        else
        {
            using var r = RSA.Create();
            r.ImportFromPem(text);
            p = r.ExportParameters(false);
        }
        return new RsaSecurityKey(p) { KeyId = ComputeKid(p) };
    }
}

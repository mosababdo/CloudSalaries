namespace MultiTenantAuth.Api.Options;

public sealed class TokenOptions
{
    public const string Section = "Tokens";

    public string Issuer { get; set; } = "";
    public string Audience { get; set; } = "";
    public int AccessMinutes { get; set; } = 10;
    public int RefreshDays { get; set; } = 7;
    public int AbsoluteDays { get; set; } = 30;
    public int ReuseLeewaySeconds { get; set; } = 5;

    /// <summary>Base64, at least 32 bytes. Keep it in a secret store, never in the database.</summary>
    public string RefreshHmacKey { get; set; } = "";

    public SigningOptions Signing { get; set; } = new();

    public TimeSpan ReuseLeeway => TimeSpan.FromSeconds(ReuseLeewaySeconds);

    public sealed class SigningOptions
    {
        /// <summary>PFX with an RSA private key (preferred).</summary>
        public string? PfxPath { get; set; }
        public string? PfxPassword { get; set; }
        /// <summary>Alternative: PEM file containing an RSA private key.</summary>
        public string? PemPath { get; set; }
        /// <summary>
        /// Public keys (PEM public key or certificate) that are published in JWKS and accepted for
        /// verification but never used to sign: the upcoming key before a rotation, the retired key after it.
        /// </summary>
        public List<string> VerificationOnlyPublicKeyPaths { get; set; } = [];
    }

    /// <returns>Every configuration problem found (empty when valid).</returns>
    public List<string> Validate()
    {
        var errors = new List<string>();

        if (!Uri.TryCreate(Issuer, UriKind.Absolute, out var iss) || iss.Scheme is not ("https" or "http")
            || !string.IsNullOrEmpty(iss.UserInfo))
            errors.Add("Tokens:Issuer must be an absolute http(s) URL without credentials");
        if (string.IsNullOrWhiteSpace(Audience)) errors.Add("Tokens:Audience is required");
        if (AccessMinutes is < 1 or > 60) errors.Add("Tokens:AccessMinutes must be 1-60");
        if (RefreshDays is < 1 or > 90) errors.Add("Tokens:RefreshDays must be 1-90");
        if (AbsoluteDays < RefreshDays || AbsoluteDays > 365)
            errors.Add("Tokens:AbsoluteDays must be >= RefreshDays and <= 365");
        if (ReuseLeewaySeconds is < 0 or > 30) errors.Add("Tokens:ReuseLeewaySeconds must be 0-30");

        try
        {
            var key = Convert.FromBase64String(RefreshHmacKey);
            if (key.Length < 32) errors.Add("Tokens:RefreshHmacKey must be at least 32 bytes (base64)");
            else if (key.Distinct().Count() < 8) errors.Add("Tokens:RefreshHmacKey looks like a placeholder, not random bytes");
        }
        catch (FormatException)
        {
            errors.Add("Tokens:RefreshHmacKey must be valid base64");
        }

        if (!string.IsNullOrEmpty(Signing.PfxPath) && !string.IsNullOrEmpty(Signing.PemPath))
            errors.Add("Tokens:Signing: set PfxPath or PemPath, not both");
        foreach (var p in Signing.VerificationOnlyPublicKeyPaths.Where(string.IsNullOrWhiteSpace))
            errors.Add("Tokens:Signing:VerificationOnlyPublicKeyPaths contains an empty entry");

        return errors;
    }
}

public sealed class TenantOptions
{
    public const string Section = "Tenancy";

    /// <summary>Tenants live at {slug}.{BaseDomain}, e.g. "example.com" gives acme.example.com.</summary>
    public string? BaseDomain { get; set; }

    /// <summary>Development convenience only. Ignored outside the Development environment.</summary>
    public string? DevelopmentTenantSlug { get; set; }

    public int CacheSeconds { get; set; } = 60;
}

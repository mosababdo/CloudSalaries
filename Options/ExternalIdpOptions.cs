namespace MultiTenantAuth.Api.Options;

public sealed class ExternalIdpOptions
{
    public const string Section = "ExternalIdps";

    public bool Enabled { get; set; }
    public int RefreshMinutes { get; set; } = 5;

    /// <summary>Exact hosts ("idp.contoso.com") or wildcard suffixes ("*.okta.com"). REQUIRED to fetch anything.</summary>
    public List<string> AllowedHosts { get; set; } = [];

    /// <summary>HTTPS ports a JWKS URL may use. Default: 443 only.</summary>
    public List<int> AllowedPorts { get; set; } = [443];

    public int MaxResponseBytes { get; set; } = 256 * 1024;
    public int TimeoutSeconds { get; set; } = 10;
    public int MaxKeys { get; set; } = 20;
}

public sealed class CsrfOptions
{
    public const string Section = "Csrf";

    /// <summary>
    /// Exact browser origins (https://app.example.com) allowed to call cookie-authenticated endpoints and
    /// to use CORS. The auth host's own origin is always allowed. Sibling tenant origins are NOT.
    /// </summary>
    public List<string> AllowedOrigins { get; set; } = [];
}

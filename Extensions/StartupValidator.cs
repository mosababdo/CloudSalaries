using System.Text.RegularExpressions;
using MultiTenantAuth.Api.Options;

namespace MultiTenantAuth.Api.Extensions;

/// <summary>Fails fast at startup with ALL configuration problems listed, instead of one at a time at runtime.</summary>
public static class StartupValidator
{
    public static void Validate(IConfiguration c, IHostEnvironment env)
    {
        var errors = new List<string>();

        var tokens = c.GetSection(TokenOptions.Section).Get<TokenOptions>() ?? new TokenOptions();
        errors.AddRange(tokens.Validate());

        var cs = c.GetConnectionString("Default");
        if (string.IsNullOrWhiteSpace(cs)) errors.Add("ConnectionStrings:Default is required");
        else if (!cs.Contains("GuidFormat=Binary16", StringComparison.OrdinalIgnoreCase))
            errors.Add("Connection string must include GuidFormat=Binary16");

        var idp = c.GetSection(ExternalIdpOptions.Section).Get<ExternalIdpOptions>() ?? new ExternalIdpOptions();
        if (idp.Enabled && idp.AllowedHosts.Count == 0)
            errors.Add("ExternalIdps:Enabled requires ExternalIdps:AllowedHosts (allowlist of IdP hosts)");
        if (idp.AllowedHosts.Any(h => h.Trim() is "*" or "*.*"))
            errors.Add("ExternalIdps:AllowedHosts must not contain a bare wildcard");

        var csrf = c.GetSection(CsrfOptions.Section).Get<CsrfOptions>() ?? new CsrfOptions();
        foreach (var o in csrf.AllowedOrigins)
            if (!Uri.TryCreate(o, UriKind.Absolute, out var u) || u.AbsolutePath != "/" || !string.IsNullOrEmpty(u.Query))
                errors.Add($"Csrf:AllowedOrigins entry '{o}' must be a bare origin like https://app.example.com");

        if (!env.IsDevelopment())
        {
            if (cs is not null)
            {
                if (cs.Contains("CHANGE_ME", StringComparison.OrdinalIgnoreCase))
                    errors.Add("ConnectionStrings:Default still contains the CHANGE_ME placeholder");
                var ssl = Regex.Match(cs, @"SslMode\s*=\s*(\w+)", RegexOptions.IgnoreCase).Groups[1].Value;
                if (!ssl.Equals("Required", StringComparison.OrdinalIgnoreCase)
                    && !ssl.Equals("VerifyCA", StringComparison.OrdinalIgnoreCase)
                    && !ssl.Equals("VerifyFull", StringComparison.OrdinalIgnoreCase))
                    errors.Add("Connection string needs SslMode=Required (or VerifyCA/VerifyFull) in production");
            }

            if (!Uri.TryCreate(tokens.Issuer, UriKind.Absolute, out var iss) || iss.Scheme != Uri.UriSchemeHttps)
                errors.Add("Tokens:Issuer must be https in production");
            if (string.IsNullOrEmpty(tokens.Signing.PfxPath) && string.IsNullOrEmpty(tokens.Signing.PemPath))
                errors.Add("Tokens:Signing:PfxPath or PemPath is required in production");
            if (string.IsNullOrEmpty(c["Tenancy:BaseDomain"]))
                errors.Add("Tenancy:BaseDomain is required in production");
            if (!string.IsNullOrEmpty(c["Tenancy:DevelopmentTenantSlug"]))
                errors.Add("Tenancy:DevelopmentTenantSlug must be empty in production");
            if (string.IsNullOrEmpty(c["DataProtection:CertificatePath"]))
                errors.Add("DataProtection:CertificatePath is required in production (key ring must be protected)");
            if (csrf.AllowedOrigins.Any(o => !o.StartsWith("https://", StringComparison.OrdinalIgnoreCase)))
                errors.Add("Csrf:AllowedOrigins must all be https in production");
            if (c.GetValue("Proxy:Enabled", false) && (c.GetSection("Proxy:KnownProxies").Get<string[]>() ?? []).Length == 0)
                errors.Add("Proxy:Enabled requires Proxy:KnownProxies (trust only your reverse proxy)");
        }

        if (errors.Count > 0)
            throw new InvalidOperationException("Invalid configuration:\n - " + string.Join("\n - ", errors));
    }
}

using Microsoft.Extensions.Options;
using MultiTenantAuth.Api.Options;

namespace MultiTenantAuth.Api.Security;

/// <summary>
/// Cookie-authenticated endpoints accept a request only when the browser says it came from an allowed origin.
/// Layers: SameSite=Strict cookie, __Secure- prefix, custom header (forces a CORS preflight), strict CORS
/// allowlist, and this Origin/Referer/Sec-Fetch-Site check.
/// </summary>
public sealed class OriginValidator(IOptions<CsrfOptions> options)
{
    public bool IsAllowed(HttpRequest r) => IsAllowed(r, options.Value.AllowedOrigins);

    public static bool IsAllowed(HttpRequest r, IEnumerable<string> allowedOrigins)
    {
        var site = r.Headers["Sec-Fetch-Site"].ToString();
        if (site.Length > 0 && site is not ("same-origin" or "same-site")) return false; // cross-site, none

        var origin = r.Headers.Origin.ToString();
        if (origin.Length == 0 && Uri.TryCreate(r.Headers.Referer.ToString(), UriKind.Absolute, out var referer))
            origin = referer.GetLeftPart(UriPartial.Authority);

        // No Origin and no Referer on a state-changing cookie request: refuse.
        if (origin.Length == 0 || origin == "null") return false;
        if (!Uri.TryCreate(origin, UriKind.Absolute, out var u)) return false;

        var normalized = u.GetLeftPart(UriPartial.Authority).ToLowerInvariant();
        var self = $"{r.Scheme}://{r.Host}".ToLowerInvariant();

        return normalized == self
               || allowedOrigins.Any(a => string.Equals(a.TrimEnd('/'), normalized, StringComparison.OrdinalIgnoreCase));
    }
}

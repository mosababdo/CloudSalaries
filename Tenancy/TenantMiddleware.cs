using System.Security.Claims;
using System.Text.RegularExpressions;
using Microsoft.Extensions.Options;
using MultiTenantAuth.Api.Options;

namespace MultiTenantAuth.Api.Tenancy;

/// <summary>
/// Rules:
///  1. Unauthenticated endpoints resolve the tenant from the subdomain or the {tenant} route value.
///  2. Authenticated requests use the tenant_id claim.
///  3. Any two sources that disagree (subdomain vs route vs claim) are rejected with 403. Never silently prefer one.
///  4. Hosts and slugs are strictly validated; malformed input is a 400 (same answer as unknown tenant).
///  5. The tenant must exist and be active.
/// </summary>
public sealed partial class TenantMiddleware(
    RequestDelegate next,
    ITenantStore store,
    IOptions<TenantOptions> options,
    IWebHostEnvironment env,
    ILogger<TenantMiddleware> log)
{
    [GeneratedRegex("^[a-z0-9](?:[a-z0-9-]{0,61}[a-z0-9])?$")]
    private static partial Regex SlugRe();

    [GeneratedRegex("^[a-z0-9.-]+$")]
    private static partial Regex HostRe();

    public async Task InvokeAsync(HttpContext ctx, TenantContext tenantCtx)
    {
        if (ctx.GetEndpoint()?.Metadata.GetMetadata<SkipTenantAttribute>() is not null)
        {
            await next(ctx);
            return;
        }

        var resolved = ResolveSlug(ctx, out var conflict);
        if (conflict)
        {
            log.LogWarning("Tenant sources disagree (subdomain vs route)");
            ctx.Response.StatusCode = StatusCodes.Status403Forbidden;
            return;
        }
        if (resolved.Invalid)
        {
            ctx.Response.StatusCode = StatusCodes.Status400BadRequest;
            return;
        }

        Guid? fromToken = Guid.TryParse(ctx.User.FindFirstValue("tenant_id"), out var g) ? g : null;
        var slug = resolved.Slug;

        TenantInfo? tenant = slug is null ? null : await store.FindBySlugAsync(slug, ctx.RequestAborted);

        if (fromToken is { } id)
        {
            if (slug is not null && (tenant is null || tenant.Id != id))
            {
                log.LogWarning("Tenant mismatch: token tenant {TokenTenant} vs host/route slug {Slug}", id, slug);
                ctx.Response.StatusCode = StatusCodes.Status403Forbidden;
                return;
            }
            tenant ??= await store.FindByIdAsync(id, ctx.RequestAborted);
        }

        if (tenant is null)
        {
            ctx.Response.StatusCode = StatusCodes.Status400BadRequest; // same answer for missing and unknown
            return;
        }
        if (!tenant.IsActive)
        {
            ctx.Response.StatusCode = StatusCodes.Status403Forbidden;
            return;
        }

        tenantCtx.Set(tenant.Id);
        await next(ctx);
    }

    private readonly record struct Resolved(string? Slug, bool Invalid);

    private Resolved ResolveSlug(HttpContext ctx, out bool conflict)
    {
        conflict = false;
        var o = options.Value;

        var host = ctx.Request.Host.Host.TrimEnd('.').ToLowerInvariant(); // "acme.example.com." is the same host
        if (host.Length is 0 or > 253) return new(null, true);

        string? sub = null;
        if (!string.IsNullOrEmpty(o.BaseDomain))
        {
            var suffix = "." + o.BaseDomain.ToLowerInvariant();
            if (host.EndsWith(suffix, StringComparison.Ordinal))
            {
                if (!HostRe().IsMatch(host)) return new(null, true);
                var label = host[..^suffix.Length];
                // Exactly one label is a tenant slug (acme.example.com), not a.b.example.com.
                if (label.Contains('.') || !SlugRe().IsMatch(label)) return new(null, true);
                sub = label;
            }
        }

        string? route = null;
        if (ctx.Request.RouteValues["tenant"]?.ToString() is { Length: > 0 } rv)
        {
            route = rv.ToLowerInvariant();
            if (!SlugRe().IsMatch(route)) return new(null, true);
        }

        if (sub is not null && route is not null && sub != route)
        {
            conflict = true;
            return new(null, false);
        }

        var slug = sub ?? route;
        if (slug is null && env.IsDevelopment() && !string.IsNullOrEmpty(o.DevelopmentTenantSlug))
            slug = o.DevelopmentTenantSlug.ToLowerInvariant();

        return new(slug, false);
    }
}

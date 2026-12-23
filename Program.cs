using Microsoft.AspNetCore.HttpOverrides;
using Microsoft.IdentityModel.Tokens;
using MultiTenantAuth.Api.Extensions;
using MultiTenantAuth.Api.Security;
using MultiTenantAuth.Api.Tenancy;
using MultiTenantAuth.Api.Development;

var builder = WebApplication.CreateBuilder(args);
builder.Services.AddMultiTenantAuth(builder.Configuration, builder.Environment);

var app = builder.Build();

// Behind a reverse proxy (nginx, IIS), enable this so rate limiting, created_ip and Origin checks see real values.
if (app.Configuration.GetValue("Proxy:Enabled", false))
{
    var fwd = new ForwardedHeadersOptions
    {
        ForwardedHeaders = ForwardedHeaders.XForwardedFor | ForwardedHeaders.XForwardedProto | ForwardedHeaders.XForwardedHost
    };
    // Trust only your proxy. Configure Proxy:KnownProxies as a list of IPs.
    fwd.KnownIPNetworks.Clear();
    fwd.KnownProxies.Clear();
    foreach (var ip in app.Configuration.GetSection("Proxy:KnownProxies").Get<string[]>() ?? [])
        fwd.KnownProxies.Add(System.Net.IPAddress.Parse(ip));
    app.UseForwardedHeaders(fwd);
}

if (!app.Environment.IsDevelopment()) app.UseHsts();
app.UseHttpsRedirection();

// Order matters: CORS answers preflights before anything else; tenant resolution needs the authenticated
// principal; authorization needs the tenant.
app.UseRouting();
if ((app.Configuration.GetSection("Csrf:AllowedOrigins").Get<string[]>() ?? []).Length > 0)
    app.UseCors(ServiceCollectionExtensions.CorsPolicy);
app.UseRateLimiter();
app.UseAuthentication();
app.UseMiddleware<TenantMiddleware>();
app.UseAuthorization();

app.MapControllers();

// Public keys for resource servers: the active key plus any verification-only keys (rotation). Tenant-independent.
app.MapGet("/.well-known/jwks.json", (SigningKeyProvider keys, HttpResponse res) =>
    {
        res.Headers.CacheControl = "public, max-age=300";
        return Results.Json(new
        {
            keys = keys.VerificationKeys.Select(k =>
            {
                var jwk = JsonWebKeyConverter.ConvertFromRSASecurityKey(k);
                return new { kty = jwk.Kty, use = "sig", alg = SecurityAlgorithms.RsaSha256, kid = k.KeyId, n = jwk.N, e = jwk.E };
            })
        });
    })
    .WithMetadata(new SkipTenantAttribute());

app.MapHealthChecks("/healthz").WithMetadata(new SkipTenantAttribute());


if (app.Environment.IsDevelopment()) await DevSeeder.RunAsync(app.Services);


app.MapGet("/", () => Results.Text("MultiTenantAuth API is running. See /healthz and /.well-known/jwks.json"))
   .WithMetadata(new SkipTenantAttribute());

app.Run();

// Lets WebApplicationFactory<Program> (integration tests) see the entry point.
public partial class Program;

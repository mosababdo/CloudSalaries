using System.Security.Cryptography.X509Certificates;
using System.Threading.RateLimiting;
using Microsoft.AspNetCore.Authentication.JwtBearer;
using Microsoft.AspNetCore.DataProtection;
using Microsoft.AspNetCore.Identity;
using Microsoft.EntityFrameworkCore;
using Microsoft.Extensions.Options;
using Microsoft.IdentityModel.Tokens;
using MultiTenantAuth.Api.Auth;
using MultiTenantAuth.Api.Data;
using MultiTenantAuth.Api.Domain;
using MultiTenantAuth.Api.Jobs;
using MultiTenantAuth.Api.Options;
using MultiTenantAuth.Api.PlatformAdmin;
using MultiTenantAuth.Api.Security;
using MultiTenantAuth.Api.Tenancy;

namespace MultiTenantAuth.Api.Extensions;

public static class ServiceCollectionExtensions
{
    public const string CorsPolicy = "spa";

    public static IServiceCollection AddMultiTenantAuth(
        this IServiceCollection services, IConfiguration config, IWebHostEnvironment env)
    {
        StartupValidator.Validate(config, env); // lists every problem at once

        services.AddOptions<Options.TokenOptions>().Bind(config.GetSection(Options.TokenOptions.Section));
        services.AddOptions<TenantOptions>().Bind(config.GetSection(TenantOptions.Section));
        services.AddOptions<ExternalIdpOptions>().Bind(config.GetSection(ExternalIdpOptions.Section));
        services.AddOptions<CsrfOptions>().Bind(config.GetSection(CsrfOptions.Section));

        AddDatabase(services, config);
        AddTenancy(services);
        AddIdentity(services, config);
        AddDataProtection(services, config, env);
        AddJwt(services);
        AddRateLimiting(services, config);
        AddCors(services, config);

        services.AddSingleton(TimeProvider.System);
        services.AddSingleton<SigningKeyProvider>();
        services.AddSingleton<RefreshTokenHasher>();
        services.AddSingleton<AccessTokenService>();
        services.AddSingleton<OriginValidator>();
        services.AddScoped<TenantSecretProtector>();
        services.AddScoped<AuthService>();
        services.AddScoped<CrossTenantQueries>(); // expose only behind a platform-admin policy

        // JWKS fetching: no redirects, no proxy, addresses vetted at connect time (SSRF / DNS rebinding).
        services.AddSingleton<JwksFetcher>();
        services.AddHttpClient("jwks").ConfigurePrimaryHttpMessageHandler(() => new SocketsHttpHandler
        {
            AllowAutoRedirect = false,
            UseProxy = false,
            ConnectTimeout = TimeSpan.FromSeconds(5),
            PooledConnectionLifetime = TimeSpan.FromMinutes(5), // re-resolve and re-vet DNS regularly
            ConnectCallback = SsrfGuard.ConnectAsync
        });
        services.AddSingleton<IssuerRegistry>();
        services.AddHostedService(sp => sp.GetRequiredService<IssuerRegistry>());
        services.AddHostedService<TokenCleanupService>();

        services.AddControllers();
        services.AddHealthChecks();
        return services;
    }

    private static void AddDatabase(IServiceCollection services, IConfiguration config)
    {
        var cs = config.GetConnectionString("Default")!;

        // Set Database:Provider to "MySql" for MySQL 8, default is MariaDB.
        var provider = config["Database:Provider"] ?? "MariaDb";
        var version = Version.Parse(config["Database:ServerVersion"] ?? "10.11.0");
        ServerVersion serverVersion = provider.Equals("MySql", StringComparison.OrdinalIgnoreCase)
            ? new MySqlServerVersion(version)
            : new MariaDbServerVersion(version);

        // Deliberately no EnableRetryOnFailure: it would turn an unknown commit into false reuse detection.
        services.AddDbContext<AppDbContext>(o => o.UseMySql(cs, serverVersion));
    }

    private static void AddTenancy(IServiceCollection services)
    {
        services.AddMemoryCache();
        services.AddScoped<TenantContext>();
        services.AddScoped<ITenantContext>(sp => sp.GetRequiredService<TenantContext>());
        services.AddSingleton<ITenantStore, TenantStore>();
    }

    private static void AddIdentity(IServiceCollection services, IConfiguration config)
    {
        services.AddIdentityCore<AppUser>(o =>
            {
                o.User.RequireUniqueEmail = true;
                o.Password.RequiredLength = 10;
                o.Lockout.AllowedForNewUsers = true;
                o.Lockout.MaxFailedAccessAttempts = config.GetValue("Lockout:MaxFailedAttempts", 5);
                o.Lockout.DefaultLockoutTimeSpan = TimeSpan.FromMinutes(config.GetValue("Lockout:Minutes", 15));
            })
            .AddRoles<AppRole>()
            .AddEntityFrameworkStores<AppDbContext>()
            .AddSignInManager();
    }

    private static void AddDataProtection(IServiceCollection services, IConfiguration config, IWebHostEnvironment env)
    {
        var dp = services.AddDataProtection()
            .SetApplicationName(config["DataProtection:ApplicationName"] ?? "MultiTenantAuth") // same on every instance
            .PersistKeysToDbContext<AppDbContext>();

        var certPath = config["DataProtection:CertificatePath"];
        if (!string.IsNullOrEmpty(certPath))
            dp.ProtectKeysWithCertificate(
                X509CertificateLoader.LoadPkcs12FromFile(certPath, config["DataProtection:CertificatePassword"]));
        // Outside Development a missing certificate was already rejected by StartupValidator.
    }

    private static void AddJwt(IServiceCollection services)
    {
        services.AddAuthentication(JwtBearerDefaults.AuthenticationScheme).AddJwtBearer();
        services.AddAuthorization();

        services.AddOptions<JwtBearerOptions>(JwtBearerDefaults.AuthenticationScheme)
            .Configure<IssuerRegistry, IOptions<Options.TokenOptions>>((o, issuers, tokenOptions) =>
            {
                var t = tokenOptions.Value;
                o.MapInboundClaims = false; // keep claim names as issued: sub, role, tenant_id
                o.TokenValidationParameters = new TokenValidationParameters
                {
                    ValidateIssuer = true,
                    IssuerValidator = (iss, _, _) =>
                        issuers.IsKnown(iss) ? iss : throw new SecurityTokenInvalidIssuerException("Unknown issuer"),
                    ValidateAudience = true,
                    ValidAudience = t.Audience,
                    // Key selection happens DURING signature validation. The kid must match exactly.
                    IssuerSigningKeyResolver = (_, token, kid, _) => issuers.GetKeys(token.Issuer, kid),
                    ValidateIssuerSigningKey = true,
                    ValidAlgorithms = [SecurityAlgorithms.RsaSha256], // pin: rejects none and HS256
                    RequireExpirationTime = true,
                    RequireSignedTokens = true,
                    ValidateLifetime = true,
                    ClockSkew = TimeSpan.FromSeconds(30),
                    NameClaimType = "sub",
                    RoleClaimType = "role"
                };
                o.Events = new JwtBearerEvents
                {
                    OnTokenValidated = ctx =>
                    {
                        if (!Guid.TryParse(ctx.Principal?.FindFirst("tenant_id")?.Value, out var claimTenant))
                        {
                            ctx.Fail("Missing tenant claim");
                            return Task.CompletedTask;
                        }

                        // An external IdP may only mint tokens for its own tenant.
                        if (issuers.TenantFor(ctx.SecurityToken.Issuer) is { } bound && bound != claimTenant)
                            ctx.Fail("Issuer is not authorized for this tenant");

                        return Task.CompletedTask;
                    }
                };
            });
    }

    private static void AddRateLimiting(IServiceCollection services, IConfiguration config)
    {
        // Built-in limiter is per instance. For a global limit behind a load balancer, enforce it at the gateway.
        var permits = config.GetValue("RateLimit:AuthPerMinute", 10);
        services.AddRateLimiter(o =>
        {
            o.RejectionStatusCode = StatusCodes.Status429TooManyRequests;
            o.AddPolicy("auth", ctx => RateLimitPartition.GetFixedWindowLimiter(
                ctx.Connection.RemoteIpAddress?.ToString() ?? "unknown",
                _ => new FixedWindowRateLimiterOptions { PermitLimit = permits, Window = TimeSpan.FromMinutes(1) }));
        });
    }

    private static void AddCors(IServiceCollection services, IConfiguration config)
    {
        var origins = config.GetSection("Csrf:AllowedOrigins").Get<string[]>() ?? [];
        if (origins.Length == 0) return; // same-origin only

        services.AddCors(o => o.AddPolicy(CorsPolicy, p => p
            .WithOrigins(origins)                      // exact origins, never "*"
            .AllowCredentials()
            .WithMethods("GET", "POST")
            .WithHeaders("Content-Type", "Authorization", "X-Requested-With")
            .SetPreflightMaxAge(TimeSpan.FromMinutes(10))));
    }
}

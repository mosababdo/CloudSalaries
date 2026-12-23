using Microsoft.AspNetCore.DataProtection.EntityFrameworkCore;
using Microsoft.AspNetCore.Identity;
using Microsoft.AspNetCore.Identity.EntityFrameworkCore;
using Microsoft.EntityFrameworkCore;
using Microsoft.EntityFrameworkCore.Metadata.Builders;
using Microsoft.EntityFrameworkCore.Storage.ValueConversion;
using MultiTenantAuth.Api.Domain;
using MultiTenantAuth.Api.Tenancy;

namespace MultiTenantAuth.Api.Data;

/// <remarks>
/// Tenant isolation decisions (see README):
///  - users, roles, refresh_tokens: tenant_id column + global query filter + write guard.
///  - user_roles / user_claims / role_claims / logins / tokens: owned through their parent's key. All access goes
///    through UserManager/RoleManager, which load the (filtered) parent first. Do not query these DbSets directly.
///  - tenants, tenant_auth_configs, data-protection keys: platform-level, not tenant-filtered.
///  - IgnoreQueryFilters() is allowed in exactly one file (PlatformAdmin/CrossTenantQueries.cs); a test enforces it.
/// </remarks>
public sealed class AppDbContext(DbContextOptions<AppDbContext> options, ITenantContext tenant)
    : IdentityDbContext<AppUser, AppRole, Guid>(options), IDataProtectionKeyContext
{
    public DbSet<Tenant> Tenants => Set<Tenant>();
    public DbSet<TenantAuthConfig> TenantAuthConfigs => Set<TenantAuthConfig>();
    public DbSet<RefreshToken> RefreshTokens => Set<RefreshToken>();
    public DbSet<DataProtectionKey> DataProtectionKeys => Set<DataProtectionKey>();

    // Fail closed: throws when no tenant has been resolved.
    private Guid CurrentTenantId => tenant.TenantId;

    protected override void ConfigureConventions(ModelConfigurationBuilder cb)
    {
        cb.Properties<DateTime>().HaveConversion<UtcConverter>();
        cb.Properties<DateTime?>().HaveConversion<UtcNullableConverter>();
    }

    protected override void OnModelCreating(ModelBuilder b)
    {
        base.OnModelCreating(b);

        b.Entity<AppUser>().ToTable("users");
        b.Entity<AppRole>().ToTable("roles");
        b.Entity<IdentityUserRole<Guid>>().ToTable("user_roles");
        b.Entity<IdentityUserClaim<Guid>>().ToTable("user_claims");
        b.Entity<IdentityUserLogin<Guid>>().ToTable("user_logins");
        b.Entity<IdentityRoleClaim<Guid>>().ToTable("role_claims");
        b.Entity<IdentityUserToken<Guid>>().ToTable("user_tokens");

        b.Entity<Tenant>(e =>
        {
            e.ToTable("tenants");
            e.HasKey(t => t.Id);
            e.Property(t => t.Slug).HasMaxLength(63).IsRequired();
            e.Property(t => t.Name).HasMaxLength(200).IsRequired();
            e.HasIndex(t => t.Slug).IsUnique().HasDatabaseName("uq_tenants_slug");
        });

        b.Entity<TenantAuthConfig>(e =>
        {
            e.ToTable("tenant_auth_configs");
            e.HasKey(t => t.TenantId);
            e.Property(t => t.Issuer).HasMaxLength(255).IsRequired();
            e.Property(t => t.JwksUri).HasMaxLength(512);
            e.HasIndex(t => t.Issuer).IsUnique().HasDatabaseName("uq_tac_issuer");
            e.HasOne<Tenant>().WithOne().HasForeignKey<TenantAuthConfig>(t => t.TenantId);
        });

        b.Entity<AppUser>(e =>
        {
            // Replace Identity's global unique indexes with per-tenant ones.
            RemoveIndexOn(e, nameof(AppUser.NormalizedUserName));
            RemoveIndexOn(e, nameof(AppUser.NormalizedEmail));
            e.HasIndex(u => new { u.TenantId, u.NormalizedUserName }).HasDatabaseName("UserNameIndex").IsUnique();
            e.HasIndex(u => new { u.TenantId, u.NormalizedEmail }).HasDatabaseName("EmailIndex").IsUnique();
            // Target of the composite tenant-aware foreign key from refresh_tokens.
            e.HasAlternateKey(u => new { u.Id, u.TenantId }).HasName("ak_users_id_tenant");
            e.HasOne<Tenant>().WithMany().HasForeignKey(u => u.TenantId);
            e.HasQueryFilter(u => u.TenantId == CurrentTenantId);
        });

        b.Entity<AppRole>(e =>
        {
            RemoveIndexOn(e, nameof(AppRole.NormalizedName));
            e.HasIndex(r => new { r.TenantId, r.NormalizedName }).HasDatabaseName("RoleNameIndex").IsUnique();
            e.HasOne<Tenant>().WithMany().HasForeignKey(r => r.TenantId);
            e.HasQueryFilter(r => r.TenantId == CurrentTenantId);
        });

        b.Entity<RefreshToken>(e =>
        {
            e.ToTable("refresh_tokens");
            e.HasKey(t => t.Id);
            e.Property(t => t.TokenHash).HasColumnType("binary(32)");
            e.Property(t => t.RevokeReason).HasMaxLength(40);
            e.Property(t => t.UserAgent).HasMaxLength(256);
            e.Property(t => t.CreatedIp).HasColumnType("varbinary(16)");
            e.HasIndex(t => t.TokenHash).IsUnique().HasDatabaseName("uq_rt_hash");
            e.HasIndex(t => t.FamilyId).HasDatabaseName("ix_rt_family");
            e.HasIndex(t => new { t.TenantId, t.UserId }).HasDatabaseName("ix_rt_user");
            e.HasIndex(t => t.ExpiresAt).HasDatabaseName("ix_rt_expires");
            e.HasOne<Tenant>().WithMany().HasForeignKey(t => t.TenantId);
            // Composite FK: the database itself refuses a token whose tenant differs from its user's tenant.
            e.HasOne<AppUser>().WithMany()
                .HasForeignKey(t => new { t.UserId, t.TenantId })
                .HasPrincipalKey(u => new { u.Id, u.TenantId })
                .OnDelete(DeleteBehavior.Cascade);
            e.HasQueryFilter(t => t.TenantId == CurrentTenantId);
        });
    }

    // ---- Write guard: no cross-tenant writes, and a row's tenant never changes ----

    public override int SaveChanges(bool acceptAllChangesOnSuccess)
    {
        EnforceTenant();
        return base.SaveChanges(acceptAllChangesOnSuccess);
    }

    public override Task<int> SaveChangesAsync(bool acceptAllChangesOnSuccess, CancellationToken ct = default)
    {
        EnforceTenant();
        return base.SaveChangesAsync(acceptAllChangesOnSuccess, ct);
    }

    private void EnforceTenant()
    {
        var current = tenant.TenantIdOrNull; // null in seeding/maintenance outside a tenant scope
        foreach (var entry in ChangeTracker.Entries<ITenantOwned>())
        {
            if (entry.State == EntityState.Modified && entry.Property(nameof(ITenantOwned.TenantId)).IsModified)
                throw new InvalidOperationException($"{entry.Metadata.ClrType.Name}.TenantId must never change");

            if (entry.State is not (EntityState.Added or EntityState.Modified)) continue;

            if (entry.State == EntityState.Added && entry.Entity.TenantId == Guid.Empty && current is { } c
                && entry.Entity is AppRole role)
                role.TenantId = c; // convenience for RoleManager.CreateAsync

            if (entry.Entity.TenantId == Guid.Empty)
                throw new InvalidOperationException($"{entry.Metadata.ClrType.Name} has no TenantId");

            if (current is { } cur && entry.Entity.TenantId != cur)
                throw new InvalidOperationException(
                    $"Cross-tenant write blocked: {entry.Metadata.ClrType.Name} belongs to another tenant");
        }
    }

    private static void RemoveIndexOn<T>(EntityTypeBuilder<T> e, string property) where T : class
    {
        var prop = e.Metadata.FindProperty(property);
        if (prop is null) return;
        var idx = e.Metadata.FindIndex(new[] { prop });
        if (idx is not null) e.Metadata.RemoveIndex(idx);
    }

    private sealed class UtcConverter() : ValueConverter<DateTime, DateTime>(
        v => v, v => DateTime.SpecifyKind(v, DateTimeKind.Utc));

    private sealed class UtcNullableConverter() : ValueConverter<DateTime?, DateTime?>(
        v => v, v => v.HasValue ? DateTime.SpecifyKind(v.Value, DateTimeKind.Utc) : v);
}

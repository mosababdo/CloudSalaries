using Microsoft.AspNetCore.Identity;
using Microsoft.EntityFrameworkCore;
using MultiTenantAuth.Api.Data;
using MultiTenantAuth.Api.Domain;
using MultiTenantAuth.Api.Tenancy;

namespace MultiTenantAuth.Api.Development;

/// <summary>Development only: creates tenant "demo" and user admin@demo.test (idempotent).</summary>
public static class DevSeeder
{
    public const string Email = "admin@demo.test";
    public const string Password = "Dev-Passw0rd!2026";

    public static async Task RunAsync(IServiceProvider sp)
    {
        await using var scope = sp.CreateAsyncScope();
        var db = scope.ServiceProvider.GetRequiredService<AppDbContext>();

        var tenant = await db.Tenants.FirstOrDefaultAsync(t => t.Slug == "demo");
        if (tenant is null)
        {
            tenant = new Tenant { Slug = "demo", Name = "Demo tenant" };
            db.Tenants.Add(tenant);
            await db.SaveChangesAsync();
        }

        scope.ServiceProvider.GetRequiredService<TenantContext>().Set(tenant.Id);
        var users = scope.ServiceProvider.GetRequiredService<UserManager<AppUser>>();
        if (await users.FindByEmailAsync(Email) is null)
        {
            var r = await users.CreateAsync(
                new AppUser { UserName = Email, Email = Email, EmailConfirmed = true, TenantId = tenant.Id }, Password);
            if (!r.Succeeded)
                throw new InvalidOperationException(string.Join("; ", r.Errors.Select(e => e.Description)));
        }
    }
}
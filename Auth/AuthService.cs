using Microsoft.AspNetCore.Identity;
using Microsoft.EntityFrameworkCore;
using Microsoft.Extensions.Options;
using MultiTenantAuth.Api.Data;
using MultiTenantAuth.Api.Domain;
using MultiTenantAuth.Api.Options;
using MultiTenantAuth.Api.Telemetry;
using MultiTenantAuth.Api.Tenancy;
using MySqlConnector;

namespace MultiTenantAuth.Api.Auth;

public sealed class AuthService(
    UserManager<AppUser> users,
    SignInManager<AppUser> signIn,
    IPasswordHasher<AppUser> passwordHasher,
    AppDbContext db,
    ITenantContext tenant,
    RefreshTokenHasher hasher,
    AccessTokenService tokens,
    IOptions<MultiTenantAuth.Api.Options.TokenOptions> options,
    TimeProvider time,
    ILogger<AuthService> log)
{
    // Hashed once so unknown-user logins cost about the same as wrong-password logins.
    private static readonly AppUser Dummy = new();
    private string? _dummyHash;

    public async Task<AuthResult> LoginAsync(string email, string password, ClientInfo client, CancellationToken ct)
    {
        var now = Now();

        // The tenant is already resolved from the host, and the query filter scopes this lookup.
        var user = await users.FindByEmailAsync(email);
        if (user is null)
        {
            _dummyHash ??= passwordHasher.HashPassword(Dummy, "dummy-password-for-timing");
            passwordHasher.VerifyHashedPassword(Dummy, _dummyHash, password);
            AuthTelemetry.Login("invalid");
            log.LogInformation(AuditEvents.LoginFailed, "Login failed: unknown user");
            return new(AuthError.InvalidCredentials);
        }

        var check = await signIn.CheckPasswordSignInAsync(user, password, lockoutOnFailure: true);
        if (!check.Succeeded)
        {
            AuthTelemetry.Login(check.IsLockedOut ? "locked_out" : "invalid");
            log.Log(LogLevel.Information, check.IsLockedOut ? AuditEvents.LockedOut : AuditEvents.LoginFailed,
                "Login failed for user {UserId} in tenant {TenantId}", user.Id, user.TenantId);
            return new(check.IsLockedOut ? AuthError.LockedOut : AuthError.InvalidCredentials);
        }

        var absolute = now.AddDays(options.Value.AbsoluteDays);
        var result = await IssueAsync(user, Guid.CreateVersion7(), null, absolute, client, now, ct);
        AuthTelemetry.Login("ok");
        log.LogInformation(AuditEvents.LoginSucceeded, "Login succeeded for user {UserId} in tenant {TenantId}", user.Id, user.TenantId);
        return result;
    }

    public async Task<AuthResult> RefreshAsync(string rawToken, ClientInfo client, CancellationToken ct)
    {
        // A deadlock (MySQL 1213) is a definite rollback, so one retry cannot be mistaken for reuse.
        // Do NOT add EnableRetryOnFailure around this: a retry after an unknown commit looks like reuse.
        for (var attempt = 0; ; attempt++)
        {
            try
            {
                return await RefreshOnceAsync(rawToken, client, ct);
            }
            catch (Exception ex) when (attempt == 0 && IsDeadlock(ex))
            {
                log.LogWarning("Deadlock during refresh; retrying once");
                db.ChangeTracker.Clear();
            }
        }
    }

    private async Task<AuthResult> RefreshOnceAsync(string rawToken, ClientInfo client, CancellationToken ct)
    {
        var hash = hasher.Hash(rawToken);

        // Read immutable owner identifiers first so every mutating path locks in the same order
        // (users row -> refresh_tokens rows), preventing logout-vs-refresh races even under READ COMMITTED.
        var meta = await db.RefreshTokens.AsNoTracking()
            .Where(t => t.TokenHash == hash)
            .Select(t => new { t.UserId, t.TenantId })
            .FirstOrDefaultAsync(ct);

        if (meta is null)
        {
            AuthTelemetry.Refresh("invalid");
            return new(AuthError.InvalidToken);
        }

        await using var tx = await db.Database.BeginTransactionAsync(ct);
        await LockUserAsync(meta.UserId, meta.TenantId, ct);
        var now = Now();

        // Atomic claim: only one caller can move used_at from NULL to a value.
        // The tenant query filter also applies here, so a token from another tenant never matches.
        var claimed = await db.RefreshTokens
            .Where(t => t.TokenHash == hash && t.UsedAt == null && t.RevokedAt == null
                        && t.ExpiresAt > now && t.AbsoluteExpiresAt > now)
            .ExecuteUpdateAsync(s => s.SetProperty(t => t.UsedAt, now), ct);

        if (claimed == 0)
        {
            var rejected = await RejectAsync(hash, now, ct);
            await tx.CommitAsync(ct);
            return rejected;
        }

        var old = await db.RefreshTokens.AsNoTracking().SingleAsync(t => t.TokenHash == hash, ct);
        var user = await users.FindByIdAsync(old.UserId.ToString());

        // Explicit tenant check as defense in depth: do not rely on Find() honoring query filters.
        if (user is null || user.TenantId != old.TenantId || await users.IsLockedOutAsync(user))
        {
            await RevokeFamilyAsync(old.FamilyId, "user_unavailable", now, ct);
            await tx.CommitAsync(ct);
            AuthTelemetry.Refresh("user_unavailable");
            return new(AuthError.InvalidToken);
        }

        var result = await IssueAsync(user, old.FamilyId, old.Id, old.AbsoluteExpiresAt, client, now, ct);
        await tx.CommitAsync(ct);
        AuthTelemetry.Refresh("ok");
        log.LogInformation(AuditEvents.RefreshSucceeded, "Refresh rotated token for user {UserId} in tenant {TenantId}", user.Id, user.TenantId);
        return result;
    }

    /// <summary>Logout: revoke the family the presented token belongs to.</summary>
    public async Task LogoutAsync(string rawToken, CancellationToken ct)
    {
        var hash = hasher.Hash(rawToken);
        var meta = await db.RefreshTokens.AsNoTracking()
            .Where(t => t.TokenHash == hash)
            .Select(t => new { t.FamilyId, t.UserId, t.TenantId })
            .FirstOrDefaultAsync(ct);
        if (meta is null) return;

        await using var tx = db.Database.CurrentTransaction is null
            ? await db.Database.BeginTransactionAsync(ct)
            : null;
        await LockUserAsync(meta.UserId, meta.TenantId, ct);
        await RevokeFamilyAsync(meta.FamilyId, "logout", Now(), ct);
        if (tx is not null) await tx.CommitAsync(ct);
    }

    /// <summary>Password change, account compromise, admin action, "sign out everywhere".</summary>
    public async Task<int> RevokeAllForUserAsync(Guid userId, string reason, CancellationToken ct)
    {
        await using var tx = db.Database.CurrentTransaction is null
            ? await db.Database.BeginTransactionAsync(ct)
            : null;
        await LockUserAsync(userId, tenant.TenantId, ct);
        var now = Now();
        var n = await db.RefreshTokens.Where(t => t.UserId == userId && t.RevokedAt == null)
            .ExecuteUpdateAsync(s => s
                .SetProperty(t => t.RevokedAt, now)
                .SetProperty(t => t.RevokeReason, reason), ct);
        if (tx is not null) await tx.CommitAsync(ct);
        AuthTelemetry.Revoked(reason, n);
        log.LogInformation(AuditEvents.AllRevoked, "Revoked {Count} tokens for user {UserId} ({Reason})", n, userId, reason);
        return n;
    }

    private Task LockUserAsync(Guid userId, Guid tenantId, CancellationToken ct) =>
        db.Database.SqlQuery<Guid>(
                $"SELECT Id AS `Value` FROM users WHERE Id = {userId} AND TenantId = {tenantId} FOR UPDATE")
            .ToListAsync(ct);

    private async Task<AuthResult> IssueAsync(AppUser user, Guid familyId, Guid? parentId,
        DateTime absoluteExpiresAt, ClientInfo client, DateTime now, CancellationToken ct)
    {
        var o = options.Value;
        var (raw, hash) = hasher.Create();
        var candidate = now.AddDays(o.RefreshDays);
        var expires = candidate < absoluteExpiresAt ? candidate : absoluteExpiresAt;

        db.RefreshTokens.Add(new RefreshToken
        {
            TenantId = user.TenantId,
            UserId = user.Id,
            FamilyId = familyId,
            TokenHash = hash,
            ParentId = parentId,
            CreatedAt = now,
            ExpiresAt = expires,
            AbsoluteExpiresAt = absoluteExpiresAt,
            UserAgent = client.UserAgent is { Length: > 256 } ua ? ua[..256] : client.UserAgent,
            CreatedIp = client.Ip
        });
        await db.SaveChangesAsync(ct);

        var access = tokens.Create(user, await users.GetRolesAsync(user), now);
        // The new refresh token is returned to the caller (it was lost in the original design).
        return new(AuthError.None, access, raw, expires, o.AccessMinutes * 60);
    }

    private async Task<AuthResult> RejectAsync(byte[] hash, DateTime now, CancellationToken ct)
    {
        var t = await db.RefreshTokens.AsNoTracking().FirstOrDefaultAsync(x => x.TokenHash == hash, ct);

        if (t is null || t.RevokedAt is not null || t.ExpiresAt <= now
            || t.AbsoluteExpiresAt <= now || t.UsedAt is not { } usedAt)
        {
            AuthTelemetry.Refresh("invalid");
            return new(AuthError.InvalidToken);
        }

        // Valid but already consumed. A very recent use is a benign race (two tabs):
        // the loser retries with the cookie the winner just received.
        if (now - usedAt <= options.Value.ReuseLeeway)
        {
            AuthTelemetry.Refresh("race_loser");
            log.LogInformation(AuditEvents.RefreshRaceLoser, "Refresh lost a benign race for family {FamilyId}", t.FamilyId);
            return new(AuthError.RetryShortly);
        }

        // NOTE (accepted trade-off): if the commit succeeded but the HTTP response was lost, the client still holds
        // the OLD token. Retrying it after the leeway lands here and revokes the family, forcing a re-login.
        // That is the safe failure mode; do not "fix" it with automatic transaction retries.
        await RevokeFamilyAsync(t.FamilyId, "reuse_detected", now, ct);
        AuthTelemetry.Refresh("reuse_detected");
        log.LogWarning(AuditEvents.ReuseDetected,
            "Refresh token reuse detected; family {FamilyId} of user {UserId} in tenant {TenantId} revoked",
            t.FamilyId, t.UserId, t.TenantId);
        return new(AuthError.ReuseDetected);
    }

    private async Task<int> RevokeFamilyAsync(Guid familyId, string reason, DateTime now, CancellationToken ct)
    {
        var n = await db.RefreshTokens.Where(t => t.FamilyId == familyId && t.RevokedAt == null)
            .ExecuteUpdateAsync(s => s
                .SetProperty(t => t.RevokedAt, now)
                .SetProperty(t => t.RevokeReason, reason), ct);
        AuthTelemetry.Revoked(reason, n);
        log.LogInformation(AuditEvents.FamilyRevoked, "Revoked family {FamilyId} ({Reason}, {Count} rows)", familyId, reason, n);
        return n;
    }

    private DateTime Now() => time.GetUtcNow().UtcDateTime;

    private static bool IsDeadlock(Exception ex)
    {
        for (var e = ex; e is not null; e = e.InnerException)
            if (e is MySqlException { ErrorCode: MySqlErrorCode.LockDeadlock }) return true;
        return false;
    }
}

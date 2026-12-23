using Microsoft.EntityFrameworkCore;
using MultiTenantAuth.Api.Data;

namespace MultiTenantAuth.Api.Jobs;

/// <summary>
/// Deletes expired rows in small batches. Used rows are kept until after they expire so reuse detection
/// still works while they could be replayed. Raw SQL bypasses the tenant query filter, which is what a
/// cross-tenant maintenance job needs. GET_LOCK ensures one instance runs it at a time.
/// </summary>
public sealed class TokenCleanupService(IServiceScopeFactory scopes, TimeProvider time, ILogger<TokenCleanupService> log)
    : BackgroundService
{
    private const int Batch = 1000;
    private static readonly string DeleteBatchSql =
        $"DELETE FROM refresh_tokens WHERE ExpiresAt < {{0}} ORDER BY ExpiresAt LIMIT {Batch}";

    // Scope the advisory lock to this database while staying well within MySQL's 64-char lock-name limit.
    private const string LockSqlExpr = "CONCAT('rt_cleanup:', LEFT(SHA2(COALESCE(DATABASE(), ''), 256), 16))";

    protected override async Task ExecuteAsync(CancellationToken ct)
    {
        try
        {
            // Jitter so a fleet restarting together does not stampede the lock.
            await Task.Delay(TimeSpan.FromSeconds(Random.Shared.Next(5, 60)), ct);

            using var timer = new PeriodicTimer(TimeSpan.FromHours(1));
            do
            {
                try { await RunOnceAsync(ct); }
                catch (Exception ex) when (ex is not OperationCanceledException)
                {
                    log.LogError(ex, "Token cleanup failed");
                }
            } while (await timer.WaitForNextTickAsync(ct));
        }
        catch (OperationCanceledException) when (ct.IsCancellationRequested)
        {
            // Normal shutdown.
        }
    }

    private async Task RunOnceAsync(CancellationToken ct)
    {
        await using var scope = scopes.CreateAsyncScope();
        var db = scope.ServiceProvider.GetRequiredService<AppDbContext>();
        var cutoff = time.GetUtcNow().UtcDateTime.AddDays(-7); // forensic retention

        // GET_LOCK is connection-scoped, so hold one connection open for the whole run.
        await db.Database.OpenConnectionAsync(ct);
        var acquired = false;
        try
        {
            acquired = (await db.Database.SqlQueryRaw<long?>($"SELECT GET_LOCK({LockSqlExpr}, 0) AS `Value`")
                .ToListAsync(ct)).FirstOrDefault() == 1;
            if (!acquired) return; // another instance is running it

            int n, total = 0;
            do
            {
                ct.ThrowIfCancellationRequested();
                n = await db.Database.ExecuteSqlRawAsync(DeleteBatchSql, [cutoff], ct);
                total += n;
                if (n == Batch) await Task.Delay(50, ct); // be gentle with the primary
            } while (n == Batch);

            if (total > 0) log.LogInformation("Token cleanup removed {Count} rows", total);
        }
        finally
        {
            // Release even when cancelled; closing the connection would release it too, this is explicit.
            if (acquired)
            {
                try { await db.Database.ExecuteSqlRawAsync($"DO RELEASE_LOCK({LockSqlExpr})", CancellationToken.None); }
                catch (Exception ex) { log.LogWarning(ex, "Could not release cleanup lock; it ends with the connection"); }
            }
            await db.Database.CloseConnectionAsync();
        }
    }
}

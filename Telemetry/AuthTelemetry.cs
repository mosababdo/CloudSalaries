using System.Diagnostics.Metrics;

namespace MultiTenantAuth.Api.Telemetry;

/// <summary>
/// Metrics (meter "MultiTenantAuth", export with OpenTelemetry: builder.Services.AddOpenTelemetry().WithMetrics(m => m.AddMeter(AuthTelemetry.MeterName)))
/// and stable audit event ids for log-based alerting. Never log tokens, hashes, passwords or e-mail addresses.
/// </summary>
public static class AuthTelemetry
{
    public const string MeterName = "MultiTenantAuth";
    private static readonly Meter M = new(MeterName);

    private static readonly Counter<long> Logins = M.CreateCounter<long>("auth.login", description: "Login attempts by result");
    private static readonly Counter<long> Refreshes = M.CreateCounter<long>("auth.refresh", description: "Refresh attempts by result");
    private static readonly Counter<long> Revocations = M.CreateCounter<long>("auth.revocation", description: "Revocations by reason");

    public static void Login(string result) => Logins.Add(1, new KeyValuePair<string, object?>("result", result));
    public static void Refresh(string result) => Refreshes.Add(1, new KeyValuePair<string, object?>("result", result));
    public static void Revoked(string reason, int count = 1) => Revocations.Add(count, new KeyValuePair<string, object?>("reason", reason));
}

public static class AuditEvents
{
    public static readonly EventId LoginSucceeded = new(1001, nameof(LoginSucceeded));
    public static readonly EventId LoginFailed = new(1002, nameof(LoginFailed));
    public static readonly EventId LockedOut = new(1003, nameof(LockedOut));
    public static readonly EventId RefreshSucceeded = new(1010, nameof(RefreshSucceeded));
    public static readonly EventId RefreshRaceLoser = new(1011, nameof(RefreshRaceLoser));
    public static readonly EventId ReuseDetected = new(1012, nameof(ReuseDetected)); // alert on this
    public static readonly EventId FamilyRevoked = new(1020, nameof(FamilyRevoked));
    public static readonly EventId AllRevoked = new(1021, nameof(AllRevoked));
    public static readonly EventId CsrfRejected = new(1030, nameof(CsrfRejected));
    public static readonly EventId TenantMismatch = new(1031, nameof(TenantMismatch));
}

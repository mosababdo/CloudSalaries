using System.ComponentModel.DataAnnotations;
using Microsoft.AspNetCore.Authorization;
using Microsoft.AspNetCore.Mvc;
using Microsoft.AspNetCore.RateLimiting;
using MultiTenantAuth.Api.Auth;
using MultiTenantAuth.Api.Security;
using MultiTenantAuth.Api.Telemetry;

namespace MultiTenantAuth.Api.Controllers;



public sealed record LoginRequest(
    [Required, EmailAddress, MaxLength(256)] string Email,
    [Required, MaxLength(256)] string Password,
    bool ReturnRefreshInBody = false);

public sealed record RefreshRequest([MaxLength(128)] string? RefreshToken);

[ApiController, Route("api/auth"), EnableRateLimiting("auth")]
public sealed class AuthController(AuthService auth, OriginValidator origins, ILogger<AuthController> log) : ControllerBase
{
    // __Secure- requires the Secure attribute; the browser enforces it. (__Host- would force Path=/, which we avoid.)
    private const string Cookie = "__Secure-rt";

    [HttpPost("login"), AllowAnonymous]
    public async Task<IActionResult> Login(LoginRequest req, CancellationToken ct)
    {
        // Cookie mode also needs CSRF protection on login (login CSRF plants the attacker's session).
        if (!req.ReturnRefreshInBody && !CsrfOk()) return CsrfRejected();

        var r = await auth.LoginAsync(req.Email, req.Password, Client(), ct);
        if (!r.Succeeded)
            return Unauthorized(new { error = r.Error == AuthError.LockedOut ? "locked_out" : "invalid_credentials" });

        return Tokens(r, bodyMode: req.ReturnRefreshInBody);
    }

    /// <summary>
    /// Browser clients: refresh token in the HttpOnly cookie (needs X-Requested-With and an allowed Origin).
    /// Native clients: send {"refreshToken": "..."} and keep it in Keychain/Keystore.
    /// </summary>
    [HttpPost("refresh"), AllowAnonymous]
    public async Task<IActionResult> Refresh([FromBody] RefreshRequest? body, CancellationToken ct)
    {
        var bodyMode = !string.IsNullOrEmpty(body?.RefreshToken);
        string? raw = body?.RefreshToken;

        if (!bodyMode)
        {
            if (!CsrfOk()) return CsrfRejected();
            Request.Cookies.TryGetValue(Cookie, out raw);
        }
        if (string.IsNullOrEmpty(raw)) return Unauthorized();

        var r = await auth.RefreshAsync(raw, Client(), ct);
        if (r.Error == AuthError.RetryShortly)
        {
            Response.Headers.RetryAfter = "1";
            return StatusCode(StatusCodes.Status409Conflict, new { error = "retry_shortly" });
        }
        if (!r.Succeeded)
        {
            if (!bodyMode) Response.Cookies.Delete(Cookie, CookieDelete());
            return Unauthorized();
        }

        return Tokens(r, bodyMode);
    }

    [HttpPost("logout"), AllowAnonymous]
    public async Task<IActionResult> Logout([FromBody] RefreshRequest? body, CancellationToken ct)
    {
        var raw = body?.RefreshToken;
        if (string.IsNullOrEmpty(raw))
        {
            // Cookie-authenticated: a cross-site page must not be able to log users out.
            if (Request.Cookies.ContainsKey(Cookie) && !CsrfOk()) return CsrfRejected();
            Request.Cookies.TryGetValue(Cookie, out raw);
        }
        if (!string.IsNullOrEmpty(raw)) await auth.LogoutAsync(raw, ct);

        Response.Cookies.Delete(Cookie, CookieDelete());
        return NoContent();
    }

    /// <summary>Sign out everywhere. Bearer-authenticated, so it is not CSRF-able.</summary>
    [HttpPost("logout-all"), Authorize]
    public async Task<IActionResult> LogoutAll(CancellationToken ct)
    {
        if (!Guid.TryParse(User.FindFirst("sub")?.Value, out var userId)) return Unauthorized();
        await auth.RevokeAllForUserAsync(userId, "logout_all", ct);
        Response.Cookies.Delete(Cookie, CookieDelete());
        return NoContent();
    }

    private bool CsrfOk() =>
        Request.Headers.ContainsKey("X-Requested-With") && origins.IsAllowed(Request);

    private IActionResult CsrfRejected()
    {
        log.LogWarning(AuditEvents.CsrfRejected, "Cookie request rejected by CSRF checks on {Path}", Request.Path);
        return StatusCode(StatusCodes.Status403Forbidden, new { error = "csrf" });
    }

    private IActionResult Tokens(AuthResult r, bool bodyMode)
    {
        Response.Headers.CacheControl = "no-store";
        if (bodyMode)
            return Ok(new
            {
                tokenType = "Bearer", accessToken = r.AccessToken, expiresIn = r.ExpiresIn,
                refreshToken = r.RefreshToken, refreshExpiresAt = r.RefreshExpiresAt
            });

        SetCookie(r.RefreshToken!, r.RefreshExpiresAt!.Value);
        return Ok(new { tokenType = "Bearer", accessToken = r.AccessToken, expiresIn = r.ExpiresIn });
    }

    private void SetCookie(string value, DateTime expiresUtc) =>
        Response.Cookies.Append(Cookie, value, new CookieOptions
        {
            HttpOnly = true,
            Secure = true,
            SameSite = SameSiteMode.Strict,
            Path = "/api/auth", // refresh, logout and logout-all only
            IsEssential = true,
            Expires = new DateTimeOffset(DateTime.SpecifyKind(expiresUtc, DateTimeKind.Utc))
            // No Domain attribute: host-only cookie, never sent to sibling tenant subdomains.
        });

    private static CookieOptions CookieDelete() =>
        new() { Path = "/api/auth", Secure = true, HttpOnly = true, SameSite = SameSiteMode.Strict };

    private ClientInfo Client() => new(Request.Headers.UserAgent.ToString(),
        HttpContext.Connection.RemoteIpAddress?.GetAddressBytes());
}

using System.Net;
using System.Net.Http.Headers;
using System.Net.Http.Json;
using System.Text.Json;

namespace MultiTenantAuth.Client;

/// <summary>
/// Thread-safe C# client for <c>MultiTenantAuth.Api</c> supporting both body-mode (native/service)
/// and cookie-mode (<c>__Secure-rt</c> + CSRF headers) authentication flows.
/// </summary>
public sealed class MultiTenantAuthClient : IMultiTenantAuthClient, IDisposable
{
    private static readonly JsonSerializerOptions JsonOptions = new(JsonSerializerDefaults.Web);
    private static readonly TimeSpan MaxRetryDelay = TimeSpan.FromSeconds(10);

    private readonly HttpClient _http;
    private readonly Uri _baseAddress;
    private readonly MultiTenantAuthClientOptions _options;
    private readonly ITokenStore _tokens;
    private readonly TimeProvider _time;
    private readonly SemaphoreSlim _refreshLock = new(1, 1);

    public MultiTenantAuthClient(
        HttpClient httpClient,
        MultiTenantAuthClientOptions? options = null,
        ITokenStore? tokenStore = null,
        TimeProvider? timeProvider = null)
    {
        _http = httpClient ?? throw new ArgumentNullException(nameof(httpClient));
        _options = options ?? new MultiTenantAuthClientOptions();
        _baseAddress = _options.BaseAddress
            ?? _http.BaseAddress
            ?? throw new ArgumentException("Set BaseAddress on MultiTenantAuthClientOptions or HttpClient.", nameof(options));
        _tokens = tokenStore ?? new InMemoryTokenStore();
        _time = timeProvider ?? TimeProvider.System;
    }

    public async Task<AuthClientResult<TokenSession>> LoginAsync(
        string email, string password, CancellationToken ct = default)
    {
        ArgumentException.ThrowIfNullOrWhiteSpace(email);
        ArgumentException.ThrowIfNullOrWhiteSpace(password);

        var body = new LoginPayload(email, password, _options.UseBodyRefreshToken);
        using var req = CreateRequest(HttpMethod.Post, "/api/auth/login");
        req.Content = JsonContent.Create(body, options: JsonOptions);
        if (!_options.UseBodyRefreshToken)
            AddCsrfHeaders(req);

        using var resp = await _http.SendAsync(req, ct).ConfigureAwait(false);
        if (!resp.IsSuccessStatusCode)
            return await ReadFailureAsync<TokenSession>(resp, ct).ConfigureAwait(false);

        var session = await ReadTokenSessionAsync(resp, ct).ConfigureAwait(false);
        if (session is null)
            return new AuthClientResult<TokenSession>(
                AuthClientError.HttpError, (int)resp.StatusCode, Message: "Empty or invalid token response.");

        await _tokens.SetAsync(session, ct).ConfigureAwait(false);
        return AuthClientResult<TokenSession>.Ok(session, (int)resp.StatusCode);
    }

    public async Task<AuthClientResult<TokenSession>> RefreshAsync(
        string? refreshToken = null, CancellationToken ct = default)
    {
        var usesStore = refreshToken is null;
        var before = usesStore ? await _tokens.GetAsync(ct).ConfigureAwait(false) : null;

        await _refreshLock.WaitAsync(ct).ConfigureAwait(false);
        try
        {
            if (usesStore)
            {
                var current = await _tokens.GetAsync(ct).ConfigureAwait(false);
                if (current is not null
                    && !string.Equals(current.AccessToken, before?.AccessToken, StringComparison.Ordinal)
                    && !current.IsAccessTokenExpiring(_time.GetUtcNow(), _options.RefreshSkew))
                {
                    return AuthClientResult<TokenSession>.Ok(current);
                }
            }

            var maxAttempts = Math.Max(1, _options.MaxRetryShortlyAttempts + 1);
            for (var attempt = 1; ; attempt++)
            {
                var current = usesStore ? await _tokens.GetAsync(ct).ConfigureAwait(false) : null;
                var explicitOrStoredToken = refreshToken ?? (_options.UseBodyRefreshToken ? current?.RefreshToken : null);
                var bodyMode = !string.IsNullOrEmpty(explicitOrStoredToken);

                if (_options.UseBodyRefreshToken && !bodyMode)
                    return new AuthClientResult<TokenSession>(
                        AuthClientError.InvalidToken, StatusCodesUnauthorized, ErrorCode: "missing_refresh_token",
                        Message: "No refresh token is available in the token store.");

                using var req = CreateRequest(HttpMethod.Post, "/api/auth/refresh");
                if (bodyMode)
                    req.Content = JsonContent.Create(new RefreshPayload(explicitOrStoredToken), options: JsonOptions);
                else
                    AddCsrfHeaders(req); // empty body POST (no Content-Type header)

                using var resp = await _http.SendAsync(req, ct).ConfigureAwait(false);
                if (resp.IsSuccessStatusCode)
                {
                    var session = await ReadTokenSessionAsync(resp, ct).ConfigureAwait(false);
                    if (session is null)
                        return new AuthClientResult<TokenSession>(
                            AuthClientError.HttpError, (int)resp.StatusCode, Message: "Empty or invalid token response.");

                    if (usesStore || string.Equals(refreshToken, (await _tokens.GetAsync(ct).ConfigureAwait(false))?.RefreshToken, StringComparison.Ordinal))
                        await _tokens.SetAsync(session, ct).ConfigureAwait(false);

                    return AuthClientResult<TokenSession>.Ok(session, (int)resp.StatusCode);
                }

                var failure = await ReadFailureAsync<TokenSession>(resp, ct).ConfigureAwait(false);

                // On 409 retry_shortly: in cookie mode the CookieContainer updates when the winner returns, so retry.
                // In body mode do NOT blindly replay the old token unless the store was updated externally,
                // because replaying past ReuseLeeway revokes the entire token family.
                if (failure.Error == AuthClientError.RetryShortly && attempt < maxAttempts)
                {
                    var delay = ClampRetryDelay(failure.RetryAfter ?? TimeSpan.FromSeconds(1));
                    await Task.Delay(delay, _time, ct).ConfigureAwait(false);

                    if (bodyMode)
                    {
                        var latest = await _tokens.GetAsync(ct).ConfigureAwait(false);
                        if (usesStore && latest is not null
                            && !string.Equals(latest.RefreshToken, explicitOrStoredToken, StringComparison.Ordinal)
                            && !latest.IsAccessTokenExpiring(_time.GetUtcNow(), _options.RefreshSkew))
                        {
                            return AuthClientResult<TokenSession>.Ok(latest);
                        }
                        return failure;
                    }
                    continue;
                }

                if (usesStore && failure.Error is AuthClientError.InvalidToken or AuthClientError.Unauthorized)
                    await _tokens.ClearAsync(ct).ConfigureAwait(false);

                return failure;
            }
        }
        finally
        {
            _refreshLock.Release();
        }
    }

    public async Task<AuthClientResult<string>> GetValidAccessTokenAsync(CancellationToken ct = default)
    {
        var current = await _tokens.GetAsync(ct).ConfigureAwait(false);
        if (current is not null && !current.IsAccessTokenExpiring(_time.GetUtcNow(), _options.RefreshSkew))
            return AuthClientResult<string>.Ok(current.AccessToken);

        var refreshed = await RefreshAsync(null, ct).ConfigureAwait(false);
        if (!refreshed.Succeeded)
            return new AuthClientResult<string>(
                refreshed.Error, refreshed.StatusCode, ErrorCode: refreshed.ErrorCode,
                RetryAfter: refreshed.RetryAfter, Message: refreshed.Message);

        return AuthClientResult<string>.Ok(refreshed.Value!.AccessToken, refreshed.StatusCode);
    }

    public async Task<AuthClientResult> LogoutAsync(string? refreshToken = null, CancellationToken ct = default)
    {
        var stored = await _tokens.GetAsync(ct).ConfigureAwait(false);
        var tokenToSend = refreshToken ?? (_options.UseBodyRefreshToken ? stored?.RefreshToken : null);
        var clearsStore = refreshToken is null
            || string.Equals(refreshToken, stored?.RefreshToken, StringComparison.Ordinal);

        using var req = CreateRequest(HttpMethod.Post, "/api/auth/logout");
        if (!string.IsNullOrEmpty(tokenToSend))
            req.Content = JsonContent.Create(new RefreshPayload(tokenToSend), options: JsonOptions);
        else
            AddCsrfHeaders(req); // cookie mode: empty body POST + CSRF headers

        using var resp = await _http.SendAsync(req, ct).ConfigureAwait(false);
        if (!resp.IsSuccessStatusCode)
            return await ReadFailureAsync(resp, ct).ConfigureAwait(false);

        if (clearsStore)
            await _tokens.ClearAsync(ct).ConfigureAwait(false);

        return AuthClientResult.Ok((int)resp.StatusCode);
    }

    public async Task<AuthClientResult> LogoutAllAsync(string? accessToken = null, CancellationToken ct = default)
    {
        var token = accessToken;
        if (string.IsNullOrEmpty(token))
        {
            var valid = await GetValidAccessTokenAsync(ct).ConfigureAwait(false);
            if (!valid.Succeeded)
                return new AuthClientResult(valid.Error, valid.StatusCode, valid.ErrorCode, valid.RetryAfter, valid.Message);
            token = valid.Value;
        }

        using var req = CreateRequest(HttpMethod.Post, "/api/auth/logout-all");
        req.Headers.Authorization = new AuthenticationHeaderValue("Bearer", token);

        using var resp = await _http.SendAsync(req, ct).ConfigureAwait(false);
        if (!resp.IsSuccessStatusCode)
            return await ReadFailureAsync(resp, ct).ConfigureAwait(false);

        if (accessToken is null)
            await _tokens.ClearAsync(ct).ConfigureAwait(false);

        return AuthClientResult.Ok((int)resp.StatusCode);
    }

    public async Task<AuthClientResult<JwksDocument>> GetJwksAsync(CancellationToken ct = default)
    {
        using var req = CreateRequest(HttpMethod.Get, "/.well-known/jwks.json");
        using var resp = await _http.SendAsync(req, ct).ConfigureAwait(false);
        if (!resp.IsSuccessStatusCode)
            return await ReadFailureAsync<JwksDocument>(resp, ct).ConfigureAwait(false);

        var jwks = await resp.Content.ReadFromJsonAsync<JwksDocument>(JsonOptions, ct).ConfigureAwait(false);
        if (jwks is null)
            return new AuthClientResult<JwksDocument>(
                AuthClientError.HttpError, (int)resp.StatusCode, Message: "Empty or invalid JWKS response.");

        return AuthClientResult<JwksDocument>.Ok(jwks, (int)resp.StatusCode);
    }

    public async Task<HealthStatus> CheckHealthAsync(CancellationToken ct = default)
    {
        using var req = CreateRequest(HttpMethod.Get, "/healthz");
        using var resp = await _http.SendAsync(req, ct).ConfigureAwait(false);
        var body = await resp.Content.ReadAsStringAsync(ct).ConfigureAwait(false);
        return new HealthStatus(resp.IsSuccessStatusCode, (int)resp.StatusCode, body);
    }

    public void Dispose() => _refreshLock.Dispose();

    private HttpRequestMessage CreateRequest(HttpMethod method, string relativePath) =>
        new(method, new Uri(_baseAddress, relativePath));

    private void AddCsrfHeaders(HttpRequestMessage req)
    {
        req.Headers.TryAddWithoutValidation("X-Requested-With", _options.RequestedWithHeaderValue);
        var origin = _options.Origin ?? _baseAddress.GetLeftPart(UriPartial.Authority);
        req.Headers.TryAddWithoutValidation("Origin", origin);
    }

    private async Task<TokenSession?> ReadTokenSessionAsync(HttpResponseMessage resp, CancellationToken ct)
    {
        var dto = await resp.Content.ReadFromJsonAsync<TokenResponsePayload>(JsonOptions, ct).ConfigureAwait(false);
        if (dto is null || string.IsNullOrEmpty(dto.AccessToken))
            return null;

        var accessExp = _time.GetUtcNow().AddSeconds(dto.ExpiresIn);
        return new TokenSession(
            TokenType: string.IsNullOrEmpty(dto.TokenType) ? "Bearer" : dto.TokenType,
            AccessToken: dto.AccessToken,
            AccessExpiresAt: accessExp,
            RefreshToken: dto.RefreshToken,
            RefreshExpiresAt: dto.RefreshExpiresAt);
    }

    private static async Task<AuthClientResult> ReadFailureAsync(HttpResponseMessage resp, CancellationToken ct)
    {
        var typed = await ReadFailureAsync<object>(resp, ct).ConfigureAwait(false);
        return new AuthClientResult(typed.Error, typed.StatusCode, typed.ErrorCode, typed.RetryAfter, typed.Message);
    }

    private static async Task<AuthClientResult<T>> ReadFailureAsync<T>(HttpResponseMessage resp, CancellationToken ct)
    {
        var status = (int)resp.StatusCode;
        var retryAfter = ParseRetryAfter(resp.Headers.RetryAfter);
        string? errorCode = null;
        string? rawBody = null;

        try
        {
            rawBody = await resp.Content.ReadAsStringAsync(ct).ConfigureAwait(false);
            if (!string.IsNullOrWhiteSpace(rawBody))
            {
                var err = JsonSerializer.Deserialize<ErrorPayload>(rawBody, JsonOptions);
                errorCode = err?.Error;
            }
        }
        catch (JsonException)
        {
            // Keep rawBody as diagnostic message when response isn't JSON.
        }

        var error = (resp.StatusCode, errorCode) switch
        {
            (HttpStatusCode.Unauthorized, "locked_out") => AuthClientError.LockedOut,
            (HttpStatusCode.Unauthorized, "invalid_credentials") => AuthClientError.InvalidCredentials,
            (HttpStatusCode.Unauthorized, _) => AuthClientError.InvalidToken,
            (HttpStatusCode.Forbidden, "csrf") => AuthClientError.CsrfRejected,
            (HttpStatusCode.Conflict, "retry_shortly") => AuthClientError.RetryShortly,
            (HttpStatusCode.BadRequest, _) => AuthClientError.BadRequest,
            (HttpStatusCode.UnsupportedMediaType, _) => AuthClientError.UnsupportedMediaType,
            (HttpStatusCode.TooManyRequests, _) => AuthClientError.RateLimited,
            _ => AuthClientError.HttpError
        };

        return new AuthClientResult<T>(error, status, ErrorCode: errorCode, RetryAfter: retryAfter, Message: rawBody);
    }

    private static TimeSpan? ParseRetryAfter(RetryConditionHeaderValue? header)
    {
        if (header is null) return null;
        if (header.Delta is { } delta) return delta;
        if (header.Date is { } date) return date - DateTimeOffset.UtcNow;
        return null;
    }

    private static TimeSpan ClampRetryDelay(TimeSpan delay)
    {
        if (delay < TimeSpan.Zero) return TimeSpan.Zero;
        return delay > MaxRetryDelay ? MaxRetryDelay : delay;
    }

    private const int StatusCodesUnauthorized = 401;

    private sealed record LoginPayload(string Email, string Password, bool ReturnRefreshInBody);
    private sealed record RefreshPayload(string? RefreshToken);
    private sealed record ErrorPayload(string? Error);
    private sealed record TokenResponsePayload(
        string? TokenType,
        string? AccessToken,
        int ExpiresIn,
        string? RefreshToken,
        DateTimeOffset? RefreshExpiresAt);
}

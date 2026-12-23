using System.Net.Http.Headers;
using System.Text;
using Microsoft.Extensions.Options;
using MultiTenantAuth.Api.Options;

namespace MultiTenantAuth.Api.Security;

/// <summary>
/// Fetches a tenant's JWKS with: URL policy, no redirects, no proxy, vetted connect addresses (see
/// <see cref="SsrfGuard"/>), a timeout and a hard response-size cap. The "jwks" client is configured in DI.
/// </summary>
public sealed class JwksFetcher(IHttpClientFactory http, IOptions<ExternalIdpOptions> options)
{
    public static bool IsAllowedUrl(string? url, ExternalIdpOptions o, out string? error) =>
        SsrfGuard.TryValidateUrl(url, o, out _, out error);

    public async Task<string> FetchAsync(string url, CancellationToken ct)
    {
        var o = options.Value;
        if (!SsrfGuard.TryValidateUrl(url, o, out var uri, out var error))
            throw new InvalidOperationException($"JWKS URL rejected: {error}");

        using var cts = CancellationTokenSource.CreateLinkedTokenSource(ct);
        cts.CancelAfter(TimeSpan.FromSeconds(o.TimeoutSeconds));

        using var req = new HttpRequestMessage(HttpMethod.Get, uri);
        req.Headers.Accept.Add(new MediaTypeWithQualityHeaderValue("application/json"));

        using var resp = await http.CreateClient("jwks")
            .SendAsync(req, HttpCompletionOption.ResponseHeadersRead, cts.Token);

        // Redirects are disabled on the handler, so any 3xx lands here and is rejected.
        if (!resp.IsSuccessStatusCode)
            throw new HttpRequestException($"JWKS endpoint returned {(int)resp.StatusCode}");
        if (resp.Content.Headers.ContentLength > o.MaxResponseBytes)
            throw new InvalidOperationException("JWKS response too large");

        await using var stream = await resp.Content.ReadAsStreamAsync(cts.Token);
        using var ms = new MemoryStream();
        var buffer = new byte[8192];
        int read;
        while ((read = await stream.ReadAsync(buffer, cts.Token)) > 0)
        {
            if (ms.Length + read > o.MaxResponseBytes)
                throw new InvalidOperationException("JWKS response too large");
            ms.Write(buffer, 0, read);
        }
        return Encoding.UTF8.GetString(ms.GetBuffer(), 0, (int)ms.Length);
    }
}

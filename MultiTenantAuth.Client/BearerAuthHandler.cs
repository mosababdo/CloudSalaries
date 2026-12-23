using System.Net;
using System.Net.Http.Headers;

namespace MultiTenantAuth.Client;

/// <summary>
/// <see cref="DelegatingHandler"/> for downstream resource-server <see cref="HttpClient"/> instances.
/// Attaches a valid Bearer access token and retries once after refreshing if the resource server returns 401.
/// </summary>
public sealed class BearerAuthHandler(IMultiTenantAuthClient authClient) : DelegatingHandler
{
    private const long MaxReplayableContentBytes = 1024 * 1024;

    protected override async Task<HttpResponseMessage> SendAsync(
        HttpRequestMessage request, CancellationToken cancellationToken)
    {
        var tokenResult = await authClient.GetValidAccessTokenAsync(cancellationToken).ConfigureAwait(false);
        if (!tokenResult.Succeeded)
            return await base.SendAsync(request, cancellationToken).ConfigureAwait(false);

        var replayableContent = await TryBufferContentAsync(request.Content, cancellationToken).ConfigureAwait(false);
        request.Headers.Authorization = new AuthenticationHeaderValue("Bearer", tokenResult.Value);

        var response = await base.SendAsync(request, cancellationToken).ConfigureAwait(false);
        if (response.StatusCode != HttpStatusCode.Unauthorized)
            return response;

        // Avoid retrying requests whose body could not be safely buffered for replay.
        if (request.Content is not null && replayableContent is null)
            return response;

        var refreshed = await authClient.RefreshAsync(null, cancellationToken).ConfigureAwait(false);
        if (!refreshed.Succeeded)
            return response;

        response.Dispose();

        using var retry = CloneRequest(request, replayableContent);
        retry.Headers.Authorization = new AuthenticationHeaderValue("Bearer", refreshed.Value!.AccessToken);
        return await base.SendAsync(retry, cancellationToken).ConfigureAwait(false);
    }

    private static async Task<(byte[] Bytes, HttpContentHeaders Headers)?> TryBufferContentAsync(
        HttpContent? content, CancellationToken ct)
    {
        if (content is null) return null;
        if (content.Headers.ContentLength is null or > MaxReplayableContentBytes) return null;

        await content.LoadIntoBufferAsync(MaxReplayableContentBytes).ConfigureAwait(false);
        var bytes = await content.ReadAsByteArrayAsync(ct).ConfigureAwait(false);
        return (bytes, content.Headers);
    }

    private static HttpRequestMessage CloneRequest(
        HttpRequestMessage source, (byte[] Bytes, HttpContentHeaders Headers)? content)
    {
        var clone = new HttpRequestMessage(source.Method, source.RequestUri) { Version = source.Version, VersionPolicy = source.VersionPolicy };

        foreach (var header in source.Headers)
            clone.Headers.TryAddWithoutValidation(header.Key, header.Value);

        foreach (var option in source.Options)
            clone.Options.Set(new HttpRequestOptionsKey<object?>(option.Key), option.Value);

        if (content is { } c)
        {
            var copy = new ByteArrayContent(c.Bytes);
            foreach (var h in c.Headers)
                copy.Headers.TryAddWithoutValidation(h.Key, h.Value);
            clone.Content = copy;
        }

        return clone;
    }
}

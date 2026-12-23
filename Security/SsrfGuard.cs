using System.Net;
using System.Net.Sockets;
using MultiTenantAuth.Api.Options;

namespace MultiTenantAuth.Api.Security;

/// <summary>
/// Defenses for server-side fetches of tenant-supplied URLs (JWKS):
///  - URL policy: https only, no credentials, allowed ports, host allowlist.
///  - Address policy: loopback, private, link-local (cloud metadata), CGNAT, multicast, reserved ranges blocked.
///  - DNS rebinding: the address check happens at CONNECT time on the exact addresses used for the socket,
///    so a hostname cannot resolve to a public IP for validation and a private one for the request.
/// </summary>
public static class SsrfGuard
{
    public static bool IsBlocked(IPAddress ip)
    {
        if (ip.IsIPv4MappedToIPv6) ip = ip.MapToIPv4();
        if (IPAddress.IsLoopback(ip) || ip.Equals(IPAddress.Any) || ip.Equals(IPAddress.IPv6Any)
            || ip.Equals(IPAddress.None) || ip.Equals(IPAddress.IPv6None)) return true;

        var b = ip.GetAddressBytes();
        if (b.Length == 4)
        {
            return b[0] == 0 || b[0] == 10 || b[0] == 127
                || (b[0] == 100 && b[1] is >= 64 and <= 127)   // CGNAT
                || (b[0] == 169 && b[1] == 254)                // link-local, cloud metadata
                || (b[0] == 172 && b[1] is >= 16 and <= 31)
                || (b[0] == 192 && b[1] == 0 && b[2] == 0)
                || (b[0] == 192 && b[1] == 168)
                || (b[0] == 198 && b[1] is 18 or 19)           // benchmarking
                || b[0] >= 224;                                // multicast, reserved, broadcast
        }

        if (ip.IsIPv6LinkLocal || ip.IsIPv6SiteLocal || ip.IsIPv6Multicast || ip.IsIPv6UniqueLocal) return true;
        if (b[0] == 0x20 && b[1] == 0x02) return true;                                   // 6to4
        if (b[0] == 0x20 && b[1] == 0x01 && b[2] == 0x00 && b[3] == 0x00) return true;  // Teredo
        if (b[0] == 0x00 && b[1] == 0x64 && b[2] == 0xff && b[3] == 0x9b) return true;   // NAT64
        return false;
    }

    public static bool TryValidateUrl(string? url, ExternalIdpOptions o, out Uri? uri, out string? error)
    {
        uri = null;
        error = null;

        if (!Uri.TryCreate(url, UriKind.Absolute, out var u)) { error = "not an absolute URL"; return false; }
        if (u.Scheme != Uri.UriSchemeHttps) { error = "https is required"; return false; }
        if (!string.IsNullOrEmpty(u.UserInfo)) { error = "credentials in URL are not allowed"; return false; }
        if (!o.AllowedPorts.Contains(u.Port)) { error = $"port {u.Port} is not allowed"; return false; }
        if (IPAddress.TryParse(u.Host.Trim('[', ']'), out var literal) && IsBlocked(literal))
        { error = "address is not allowed"; return false; }
        if (o.AllowedHosts.Count == 0) { error = "ExternalIdps:AllowedHosts is empty"; return false; }
        if (!o.AllowedHosts.Any(h => HostMatches(u.IdnHost, h))) { error = "host is not on the allowlist"; return false; }

        uri = u;
        return true;
    }

    public static bool HostMatches(string host, string pattern)
    {
        host = host.TrimEnd('.').ToLowerInvariant();
        pattern = pattern.Trim().TrimEnd('.').ToLowerInvariant();
        if (pattern.StartsWith("*.")) return host.EndsWith(pattern[1..], StringComparison.Ordinal) && host.Length > pattern.Length - 1;
        return host == pattern;
    }

    /// <summary>SocketsHttpHandler.ConnectCallback: resolve, vet every address, connect to the vetted address.</summary>
    public static async ValueTask<Stream> ConnectAsync(SocketsHttpConnectionContext ctx, CancellationToken ct)
    {
        var addrs = await Dns.GetHostAddressesAsync(ctx.DnsEndPoint.Host, ct);
        // Reject if ANY record is blocked: a mixed answer is a classic rebinding setup.
        if (addrs.Length == 0 || addrs.Any(IsBlocked))
            throw new HttpRequestException("Destination address is not allowed");

        Exception? last = null;
        foreach (var a in addrs)
        {
            var s = new Socket(a.AddressFamily, SocketType.Stream, ProtocolType.Tcp) { NoDelay = true };
            try
            {
                await s.ConnectAsync(new IPEndPoint(a, ctx.DnsEndPoint.Port), ct);
                return new NetworkStream(s, ownsSocket: true);
            }
            catch (Exception ex)
            {
                s.Dispose();
                last = ex;
            }
        }
        throw new HttpRequestException("Could not connect", last);
    }
}

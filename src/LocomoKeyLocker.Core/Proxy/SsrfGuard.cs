using System.Net;
using System.Net.Sockets;

namespace LocomoKeyLocker.Core.Proxy;

/// <summary>
/// Anti-SSRF guard checking resolved IP addresses before outbound proxy connections.
/// Blocks loopback, RFC1918 private, link-local (metadata), multicast, and IPv6 ULA ranges
/// unless explicitly opted in for a pinned local endpoint.
/// </summary>
public static class SsrfGuard
{
    public static async Task<(bool Allowed, string Reason)> ValidateHostAsync(
        Uri targetUri,
        bool allowLoopback = false,
        CancellationToken ct = default)
    {
        if (IPAddress.TryParse(targetUri.Host, out var literalIp))
        {
            return ValidateIp(literalIp, allowLoopback);
        }

        IPAddress[] addresses;
        try
        {
            addresses = await Dns.GetHostAddressesAsync(targetUri.Host, ct).ConfigureAwait(false);
        }
        catch (SocketException ex)
        {
            return (false, $"DNS resolution failed for '{targetUri.Host}': {ex.Message}");
        }

        if (addresses.Length == 0)
            return (false, $"DNS returned no addresses for '{targetUri.Host}'.");

        foreach (var ip in addresses)
        {
            var check = ValidateIp(ip, allowLoopback);
            if (!check.Allowed)
                return check;
        }

        return (true, "OK");
    }

    public static (bool Allowed, string Reason) ValidateIp(IPAddress address, bool allowLoopback = false)
    {
        IPAddress ip = address.IsIPv4MappedToIPv6 ? address.MapToIPv4() : address;

        if (IPAddress.IsLoopback(ip))
        {
            return allowLoopback
                ? (true, "Loopback explicitly allowed.")
                : (false, $"SSRF blocked loopback address: {ip}");
        }

        if (ip.AddressFamily == AddressFamily.InterNetwork)
        {
            byte[] b = ip.GetAddressBytes();
            if (b[0] == 0) return (false, $"SSRF blocked unspecified IPv4: {ip}");
            if (b[0] == 10) return (false, $"SSRF blocked private IPv4 (10/8): {ip}");
            if (b[0] == 100 && b[1] is >= 64 and <= 127) return (false, $"SSRF blocked CGNAT IPv4: {ip}");
            if (b[0] == 169 && b[1] == 254) return (false, $"SSRF blocked link-local/metadata IPv4: {ip}");
            if (b[0] == 172 && b[1] is >= 16 and <= 31) return (false, $"SSRF blocked private IPv4 (172.16/12): {ip}");
            if (b[0] == 192 && b[1] == 168) return (false, $"SSRF blocked private IPv4 (192.168/16): {ip}");
            if (b[0] >= 224) return (false, $"SSRF blocked multicast/reserved IPv4: {ip}");
            return (true, "OK");
        }

        if (ip.AddressFamily == AddressFamily.InterNetworkV6)
        {
            if (ip.Equals(IPAddress.IPv6Any)) return (false, "SSRF blocked ::.");
            if (ip.IsIPv6LinkLocal) return (false, $"SSRF blocked IPv6 link-local: {ip}");
            if (ip.IsIPv6SiteLocal) return (false, $"SSRF blocked IPv6 site-local: {ip}");
            if (ip.IsIPv6Multicast) return (false, $"SSRF blocked IPv6 multicast: {ip}");
            byte first = ip.GetAddressBytes()[0];
            if ((first & 0xFE) == 0xFC) return (false, $"SSRF blocked IPv6 ULA: {ip}");
            return (true, "OK");
        }

        return (false, $"Unsupported address family: {ip.AddressFamily}");
    }
}

namespace LocomoKeyLocker.Core.Proxy;

public sealed record PinValidationResult(bool Allowed, string Code, string Reason, string? MatchedBaseUrl = null);

/// <summary>
/// Mandatory fail-closed Base-URL Pinning validator for API Proxy & Upstream MCP Proxy.
/// Enforces exact scheme/host/port origin matching, normalized path-prefix matching,
/// rejects userinfo confusion, rejects traversal/backslash tricks, and disables wildcards.
/// </summary>
public static class BaseUrlPinValidator
{
    public static PinValidationResult Validate(string targetUrl, IReadOnlyCollection<string>? allowedBaseUrls, bool allowInsecureLocalHttp = false)
    {
        if (allowedBaseUrls is null || allowedBaseUrls.Count == 0)
            return new PinValidationResult(false, "URL_PIN_REQUIRED", "Secret has no allowed_base_urls configured (fail-closed).");

        if (string.IsNullOrWhiteSpace(targetUrl))
            return new PinValidationResult(false, "INVALID_URL", "Target URL cannot be empty.");

        if (targetUrl.Contains('\\') || targetUrl.Contains("\r") || targetUrl.Contains("\n"))
            return new PinValidationResult(false, "INVALID_URL", "Target URL contains forbidden characters.");

        if (!Uri.TryCreate(targetUrl, UriKind.Absolute, out var targetUri))
            return new PinValidationResult(false, "INVALID_URL", "Target URL is not a valid absolute URI.");

        if (!string.IsNullOrEmpty(targetUri.UserInfo))
            return new PinValidationResult(false, "USERINFO_FORBIDDEN", "URLs with embedded userinfo (@) are forbidden.");

        if (targetUri.Scheme != Uri.UriSchemeHttps &&
            !(allowInsecureLocalHttp && targetUri.Scheme == Uri.UriSchemeHttp && targetUri.IsLoopback))
        {
            return new PinValidationResult(false, "HTTPS_REQUIRED", $"Scheme '{targetUri.Scheme}' is not allowed; HTTPS is required.");
        }

        string? normalizedTargetPath = NormalizePath(targetUri.AbsolutePath);
        if (normalizedTargetPath is null)
            return new PinValidationResult(false, "PATH_TRAVERSAL_BLOCKED", "Target URL path contains forbidden traversal segments.");

        foreach (var rawBase in allowedBaseUrls)
        {
            if (string.IsNullOrWhiteSpace(rawBase))
                continue;
            if (!Uri.TryCreate(rawBase.Trim(), UriKind.Absolute, out var baseUri))
                continue;
            if (!string.IsNullOrEmpty(baseUri.UserInfo))
                continue;
            if (baseUri.Host.Contains('*'))
                continue; // Zero wildcard default

            bool schemeMatch = string.Equals(targetUri.Scheme, baseUri.Scheme, StringComparison.OrdinalIgnoreCase);
            bool hostMatch = string.Equals(targetUri.Host, baseUri.Host, StringComparison.OrdinalIgnoreCase);
            bool portMatch = targetUri.Port == baseUri.Port;

            if (!schemeMatch || !hostMatch || !portMatch)
                continue;

            string? normalizedBasePath = NormalizePath(baseUri.AbsolutePath);
            if (normalizedBasePath is null)
                continue;

            if (PathMatchesPrefix(normalizedTargetPath, normalizedBasePath))
            {
                return new PinValidationResult(true, "ALLOWED", "Matched pinned base URL.", baseUri.ToString());
            }
        }

        return new PinValidationResult(false, "URL_NOT_PINNED", $"Destination '{targetUri.GetLeftPart(UriPartial.Authority)}{normalizedTargetPath}' does not match any pinned base URL.");
    }

    private static string? NormalizePath(string rawPath)
    {
        if (string.IsNullOrEmpty(rawPath))
            return "/";

        // Decode repeatedly (max 2 passes) to catch %2e%2e or double-encoded traversal
        string decoded = rawPath;
        for (int i = 0; i < 2; i++)
        {
            string next = Uri.UnescapeDataString(decoded);
            if (next == decoded)
                break;
            decoded = next;
        }

        if (decoded.Contains('\\') || decoded.Contains('\0'))
            return null;

        var segments = decoded.Split('/', StringSplitOptions.RemoveEmptyEntries);
        foreach (var seg in segments)
        {
            if (seg == "." || seg == "..")
                return null;
        }

        return "/" + string.Join('/', segments);
    }

    private static bool PathMatchesPrefix(string targetPath, string basePath)
    {
        if (basePath == "/")
            return true;

        if (string.Equals(targetPath, basePath, StringComparison.Ordinal))
            return true;

        string baseWithSlash = basePath.EndsWith('/') ? basePath : basePath + "/";
        return targetPath.StartsWith(baseWithSlash, StringComparison.Ordinal);
    }
}

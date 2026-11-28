using Alastor.Core.Platform;
using Microsoft.Extensions.Options;

namespace Alastor.Server.Services;

/// <summary>
/// The agent version this server hands out at <c>/install/agent/</c>, which enrolled agents update themselves to. The
/// installer writes it to <c>VERSION</c> next to the binaries; without that file it is the server's own version, since
/// a release installs both together. Null when there is nothing to offer: no binaries or checksums, or a dev build.
/// </summary>
public sealed class AgentReleaseService(IOptions<AlastorOptions> options, TimeProvider time)
{
    private static readonly TimeSpan CacheFor = TimeSpan.FromSeconds(30);
    private (DateTime At, string? Version)? _cache;

    public string? TargetVersion
    {
        get
        {
            var now = time.GetUtcNow().UtcDateTime;
            if (_cache is { } c && now - c.At < CacheFor) return c.Version;
            var version = Resolve(options.Value.AgentDownloadDir);
            _cache = (now, version);
            return version;
        }
    }

    public static string? Resolve(string dir)
    {
        try
        {
            if (!File.Exists(Path.Combine(dir, "SHA256SUMS")) || !Directory.EnumerateFiles(dir, "alastor-agent-linux-*").Any()) return null;
            var file = Path.Combine(dir, "VERSION");
            var version = (File.Exists(file) ? File.ReadAllText(file) : Updates.UpdateCheckService.CurrentVersion).Trim().TrimStart('v', 'V');
            return Versions.IsRelease(version) ? version : null;
        }
        catch (Exception ex) when (ex is IOException or UnauthorizedAccessException)
        {
            return null;
        }
    }
}

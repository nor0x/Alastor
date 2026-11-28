namespace Alastor.Core.Platform;

/// <summary>Release versions ("0.3.1", "v0.3.1", "0.4.0-rc.1"), compared the way the release tags are: numbers first, a prerelease below its release.</summary>
public static class Versions
{
    /// <summary>True when <paramref name="candidate"/> is strictly newer than <paramref name="current"/>. False when either doesn't parse ("dev").</summary>
    public static bool IsNewer(string current, string candidate) =>
        TryParse(candidate, out var next) && TryParse(current, out var running)
        && (next > running || next == running && IsPrerelease(current) && !IsPrerelease(candidate));

    public static bool IsRelease(string value) => TryParse(value, out _);

    private static bool IsPrerelease(string value) => value.Split('+')[0].Contains('-');

    private static bool TryParse(string value, out Version version)
    {
        var v = value.Trim().TrimStart('v', 'V');
        var cut = v.IndexOfAny(['-', '+']);
        if (cut >= 0) v = v[..cut];
        if (Version.TryParse(v, out var parsed))
        {
            // Normalize "1.2" and "1.2.0" so they compare equal.
            version = new Version(parsed.Major, parsed.Minor, Math.Max(parsed.Build, 0));
            return true;
        }
        version = new Version();
        return false;
    }
}

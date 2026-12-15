using System.Globalization;

namespace Alastor.Core.Processes;

/// <summary>Parsers for the <c>/proc</c> files the process sampler reads.</summary>
public static class ProcessParsers
{
    public const int MaxCommandLength = 200;

    /// <summary>
    /// Parses <c>/proc/[pid]/stat</c>. The name sits in parentheses and may itself contain spaces and parentheses, so the
    /// fields after it are counted from the last <c>)</c>.
    /// </summary>
    public static ProcStat? ParseStat(string text)
    {
        var open = text.IndexOf('(');
        var close = text.LastIndexOf(')');
        if (open <= 0 || close < open) return null;
        if (!int.TryParse(text.AsSpan(0, open).Trim(), NumberStyles.None, CultureInfo.InvariantCulture, out var pid)) return null;
        var comm = text[(open + 1)..close];
        var f = text[(close + 1)..].Split(' ', StringSplitOptions.RemoveEmptyEntries);
        // f[0] = field 3 (state), so field n is f[n - 3].
        if (f.Length < 22 || f[0].Length != 1) return null;
        if (!int.TryParse(f[1], NumberStyles.Integer, CultureInfo.InvariantCulture, out var ppid)
            || !ulong.TryParse(f[11], NumberStyles.None, CultureInfo.InvariantCulture, out var utime)
            || !ulong.TryParse(f[12], NumberStyles.None, CultureInfo.InvariantCulture, out var stime)
            || !int.TryParse(f[17], NumberStyles.Integer, CultureInfo.InvariantCulture, out var threads)
            || !ulong.TryParse(f[19], NumberStyles.None, CultureInfo.InvariantCulture, out var start)
            || !long.TryParse(f[21], NumberStyles.Integer, CultureInfo.InvariantCulture, out var rss))
            return null;
        return new ProcStat(pid, comm, f[0][0], ppid, utime + stime, threads, start, Math.Max(0, rss));
    }

    /// <summary>Total and idle (idle + iowait) ticks from the aggregate <c>cpu</c> line of <c>/proc/stat</c>.</summary>
    public static (ulong Total, ulong Idle)? ParseCpuTotals(string procStat)
    {
        var first = procStat.Split('\n', 2)[0];
        var parts = first.Split(' ', StringSplitOptions.RemoveEmptyEntries);
        if (parts.Length < 6 || parts[0] != "cpu") return null;
        var v = new ulong[Math.Min(8, parts.Length - 1)];
        for (var i = 0; i < v.Length; i++)
            if (!ulong.TryParse(parts[i + 1], NumberStyles.None, CultureInfo.InvariantCulture, out v[i])) return null;
        return (v.Aggregate(0UL, (a, b) => a + b), v[3] + v[4]);
    }

    /// <summary>The number of <c>cpuN</c> lines in <c>/proc/stat</c>, at least 1.</summary>
    public static int CountCpus(string procStat) =>
        Math.Max(1, procStat.Split('\n').Count(l => l.Length > 3 && l.StartsWith("cpu", StringComparison.Ordinal) && char.IsAsciiDigit(l[3])));

    /// <summary>The real uid from the <c>Uid:</c> line of <c>/proc/[pid]/status</c>.</summary>
    public static int? ParseUid(string status)
    {
        foreach (var line in status.Split('\n'))
        {
            if (!line.StartsWith("Uid:", StringComparison.Ordinal)) continue;
            var parts = line[4..].Split((char[])['\t', ' '], StringSplitOptions.RemoveEmptyEntries);
            return parts.Length > 0 && int.TryParse(parts[0], NumberStyles.None, CultureInfo.InvariantCulture, out var uid) ? uid : null;
        }
        return null;
    }

    /// <summary>Bytes the process caused to be read from and written to storage, from <c>/proc/[pid]/io</c>.</summary>
    public static (long Read, long Write)? ParseIo(string io)
    {
        long? read = null, write = null;
        foreach (var line in io.Split('\n'))
        {
            var i = line.IndexOf(':');
            if (i < 0) continue;
            var key = line[..i];
            if (key is not ("read_bytes" or "write_bytes")) continue;
            if (!long.TryParse(line[(i + 1)..].Trim(), NumberStyles.None, CultureInfo.InvariantCulture, out var v)) continue;
            if (key == "read_bytes") read = v; else write = v;
        }
        return read is { } r && write is { } w ? (r, w) : null;
    }

    /// <summary>
    /// <c>/proc/[pid]/cmdline</c> with its NUL separators as spaces, shortened. Kernel threads have none and show as
    /// <c>[name]</c>, as in ps and top.
    /// </summary>
    public static string ParseCmdline(string? raw, string comm)
    {
        var cmd = (raw ?? "").Replace('\0', ' ').Trim();
        if (cmd.Length == 0) return $"[{comm}]";
        cmd = string.Concat(cmd.Select(c => char.IsControl(c) ? ' ' : c));
        return cmd.Length > MaxCommandLength ? cmd[..(MaxCommandLength - 1)] + "…" : cmd;
    }

    /// <summary>uid → user name from <c>/etc/passwd</c>.</summary>
    public static Dictionary<int, string> ParsePasswd(string passwd)
    {
        var users = new Dictionary<int, string>();
        foreach (var line in passwd.Split('\n'))
        {
            var f = line.Split(':');
            if (f.Length < 3 || f[0].Length == 0 || line.StartsWith('#')) continue;
            if (int.TryParse(f[2], NumberStyles.None, CultureInfo.InvariantCulture, out var uid)) users.TryAdd(uid, f[0]);
        }
        return users;
    }

    /// <summary><c>MemTotal</c> from <c>/proc/meminfo</c>, in bytes.</summary>
    public static long ParseMemTotal(string meminfo)
    {
        foreach (var line in meminfo.Split('\n'))
        {
            var parts = line.Split(' ', StringSplitOptions.RemoveEmptyEntries);
            if (parts.Length >= 2 && parts[0] == "MemTotal:" && long.TryParse(parts[1], NumberStyles.None, CultureInfo.InvariantCulture, out var kb))
                return kb * 1024;
        }
        return 0;
    }
}

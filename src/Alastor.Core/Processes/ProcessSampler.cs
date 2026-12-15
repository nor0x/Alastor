using System.Globalization;

namespace Alastor.Core.Processes;

/// <summary>
/// Records processes for a few seconds, like watching top: reads every <c>/proc/[pid]</c> once a second and reports the
/// busiest ones. Runs only when the dashboard asks for it.
/// </summary>
public sealed class ProcessSampler(string procRoot = "/proc", string passwdPath = "/etc/passwd", TimeProvider? time = null)
{
    public const int MinSeconds = 1;
    public const int MaxSeconds = 60;
    public const int DefaultSeconds = 5;

    private readonly TimeProvider _time = time ?? TimeProvider.System;

    public async Task<ProcessSample> SampleAsync(int seconds, CancellationToken ct)
    {
        seconds = Math.Clamp(seconds, MinSeconds, MaxSeconds);
        var procStat = Read(Path.Combine(procRoot, "stat")) ?? "";
        var cpuCount = ProcessParsers.CountCpus(procStat);
        var memTotal = ProcessParsers.ParseMemTotal(Read(Path.Combine(procRoot, "meminfo")) ?? "");
        var users = ProcessParsers.ParsePasswd(Read(passwdPath) ?? "");

        // uid and command line don't change while a process lives, so they are read once per process.
        var known = new Dictionary<(int, ulong), (int? Uid, string Command)>();
        var snapshots = new List<ProcSnapshot> { ReadSnapshot(known) };
        for (var i = 0; i < seconds; i++)
        {
            await Task.Delay(TimeSpan.FromSeconds(1), _time, ct);
            snapshots.Add(ReadSnapshot(known));
        }
        return ProcessSampleBuilder.Build(snapshots, cpuCount, memTotal, Environment.SystemPageSize, users);
    }

    public ProcSnapshot ReadSnapshot(Dictionary<(int, ulong), (int? Uid, string Command)>? known = null)
    {
        known ??= [];
        var at = _time.GetUtcNow().UtcDateTime;
        var totals = ProcessParsers.ParseCpuTotals(Read(Path.Combine(procRoot, "stat")) ?? "") ?? (0, 0);
        var entries = new List<ProcEntry>();
        IEnumerable<string> dirs;
        try { dirs = Directory.EnumerateDirectories(procRoot); }
        catch (Exception ex) when (ex is IOException or UnauthorizedAccessException) { dirs = []; }
        foreach (var dir in dirs)
        {
            var name = Path.GetFileName(dir);
            if (name.Length == 0 || !name.All(char.IsAsciiDigit)) continue;
            // A process can exit between any two reads; whatever is missing is skipped.
            if (Read(Path.Combine(dir, "stat")) is not { } statText || ProcessParsers.ParseStat(statText) is not { } stat) continue;
            var key = (stat.Pid, stat.StartTime);
            if (!known.TryGetValue(key, out var fixedInfo))
            {
                var uid = Read(Path.Combine(dir, "status")) is { } status ? ProcessParsers.ParseUid(status) : null;
                fixedInfo = (uid, ProcessParsers.ParseCmdline(Read(Path.Combine(dir, "cmdline")), stat.Comm));
                known[key] = fixedInfo;
            }
            var io = Read(Path.Combine(dir, "io")) is { } ioText ? ProcessParsers.ParseIo(ioText) : null;
            entries.Add(new ProcEntry(stat, fixedInfo.Uid, io?.Read, io?.Write, fixedInfo.Command));
        }
        return new ProcSnapshot(at, totals.Total, totals.Idle, entries);
    }

    private static string? Read(string path)
    {
        try { return File.ReadAllText(path); }
        catch (Exception ex) when (ex is IOException or UnauthorizedAccessException) { return null; }
    }
}

/// <summary>Turns successive snapshots into a <see cref="ProcessSample"/>. Pure, so it can be tested with made-up readings.</summary>
public static class ProcessSampleBuilder
{
    public const int TopByCpu = 25;
    public const int TopByMemory = 25;
    public const int TopByIo = 10;

    private sealed class Track(ProcEntry first)
    {
        public ProcEntry First { get; } = first;
        public ProcEntry Last { get; set; } = first;
        public double PeakCpu { get; set; }
        public long PeakRssPages { get; set; } = first.Stat.RssPages;
    }

    public static ProcessSample Build(IReadOnlyList<ProcSnapshot> snapshots, int cpuCount, long memoryTotalBytes, long pageSize, IReadOnlyDictionary<int, string> users)
    {
        if (snapshots.Count == 0) throw new ArgumentException("At least one snapshot is needed.", nameof(snapshots));
        cpuCount = Math.Max(1, cpuCount);
        var tracks = new Dictionary<(int, ulong), Track>();
        var series = new List<double>();
        ProcSnapshot? prev = null;
        foreach (var snap in snapshots)
        {
            var dTotal = prev is null || snap.TotalTicks <= prev.TotalTicks ? 0UL : snap.TotalTicks - prev.TotalTicks;
            if (prev is not null && dTotal > 0)
            {
                var dIdle = snap.IdleTicks >= prev.IdleTicks ? snap.IdleTicks - prev.IdleTicks : 0;
                series.Add(Round(100.0 * (1 - Math.Min(1.0, (double)dIdle / dTotal))));
            }
            foreach (var e in snap.Processes)
            {
                var key = (e.Stat.Pid, e.Stat.StartTime);
                if (!tracks.TryGetValue(key, out var t))
                {
                    tracks[key] = new Track(e);
                    continue;
                }
                if (dTotal > 0 && e.Stat.CpuTicks >= t.Last.Stat.CpuTicks)
                    t.PeakCpu = Math.Max(t.PeakCpu, Share(e.Stat.CpuTicks - t.Last.Stat.CpuTicks, dTotal, cpuCount));
                t.PeakRssPages = Math.Max(t.PeakRssPages, e.Stat.RssPages);
                t.Last = e;
            }
            prev = snap;
        }

        var first = snapshots[0];
        var last = snapshots[^1];
        var windowTicks = last.TotalTicks > first.TotalTicks ? last.TotalTicks - first.TotalTicks : 0;
        var seconds = Math.Max(0, (last.AtUtc - first.AtUtc).TotalSeconds);
        var all = tracks.Values.Select(t =>
        {
            var s = t.Last.Stat;
            var cpu = windowTicks > 0 && s.CpuTicks >= t.First.Stat.CpuTicks ? Share(s.CpuTicks - t.First.Stat.CpuTicks, windowTicks, cpuCount) : 0;
            var rss = s.RssPages * pageSize;
            return new ProcessInfo(
                s.Pid, s.PPid,
                t.Last.Uid is { } uid ? users.GetValueOrDefault(uid, uid.ToString(CultureInfo.InvariantCulture)) : "?",
                s.Comm, t.Last.Command, s.State.ToString(), s.Threads,
                cpu, Math.Max(cpu, t.PeakCpu),
                rss, t.PeakRssPages * pageSize,
                memoryTotalBytes > 0 ? Round(100.0 * rss / memoryTotalBytes) : 0,
                Rate(t.First.ReadBytes, t.Last.ReadBytes, seconds),
                Rate(t.First.WriteBytes, t.Last.WriteBytes, seconds));
        }).ToList();

        var keep = all.OrderByDescending(p => p.CpuPercent).ThenByDescending(p => p.CpuPeakPercent).Take(TopByCpu)
            .Concat(all.OrderByDescending(p => p.RssBytes).Take(TopByMemory))
            .Concat(all.Where(p => p.ReadBytesPerSec + p.WriteBytesPerSec > 0).OrderByDescending(p => p.ReadBytesPerSec + p.WriteBytesPerSec).Take(TopByIo))
            .DistinctBy(p => p.Pid)
            .OrderByDescending(p => p.CpuPercent).ThenByDescending(p => p.RssBytes)
            .ToList();

        return new ProcessSample(first.AtUtc, Math.Round(seconds, 1), cpuCount, memoryTotalBytes, last.Processes.Count, series,
            snapshots.Any(s => s.Processes.Any(p => p.ReadBytes is not null)), keep);
    }

    private static double Share(ulong ticks, ulong totalTicks, int cpuCount) => Round(100.0 * ticks / totalTicks * cpuCount);

    private static long Rate(long? from, long? to, double seconds) =>
        from is { } a && to is { } b && b > a && seconds > 0 ? (long)((b - a) / seconds) : 0;

    private static double Round(double v) => Math.Round(v, 1);
}

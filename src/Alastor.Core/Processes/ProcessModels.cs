namespace Alastor.Core.Processes;

/// <summary>
/// A few seconds of process activity on one host, recorded on demand from the dashboard (a top-style view).
/// </summary>
/// <param name="DurationSeconds">How long the agent actually recorded.</param>
/// <param name="CpuSeries">Whole-host CPU use, percent of all cores, one value per second of the recording.</param>
/// <param name="ProcessCount">Processes running when the recording ended.</param>
/// <param name="IoAvailable">Per-process disk I/O could be read (<c>/proc/[pid]/io</c> needs root).</param>
/// <param name="Processes">The busiest processes by CPU, memory and disk I/O; the rest are left out.</param>
public sealed record ProcessSample(
    DateTime StartedAtUtc,
    double DurationSeconds,
    int CpuCount,
    long MemoryTotalBytes,
    int ProcessCount,
    IReadOnlyList<double> CpuSeries,
    bool IoAvailable,
    IReadOnlyList<ProcessInfo> Processes);

/// <summary>One process over the recording.</summary>
/// <param name="CpuPercent">Average CPU over the recording, like top: 100 means one full core.</param>
/// <param name="CpuPeakPercent">The busiest one-second interval.</param>
/// <param name="RssBytes">Resident memory at the last reading.</param>
/// <param name="MemoryPercent"><see cref="RssBytes"/> as a share of the host's memory.</param>
/// <param name="Command">The full command line (shortened), or <c>[name]</c> for a kernel thread.</param>
public sealed record ProcessInfo(
    int Pid,
    int PPid,
    string User,
    string Name,
    string Command,
    string State,
    int Threads,
    double CpuPercent,
    double CpuPeakPercent,
    long RssBytes,
    long RssPeakBytes,
    double MemoryPercent,
    long ReadBytesPerSec,
    long WriteBytesPerSec);

/// <summary>The fields of <c>/proc/[pid]/stat</c> the sampler uses.</summary>
/// <param name="CpuTicks">utime + stime, in clock ticks.</param>
/// <param name="StartTime">Ticks after boot the process started; with the pid it tells a reused pid apart.</param>
public readonly record struct ProcStat(int Pid, string Comm, char State, int PPid, ulong CpuTicks, int Threads, ulong StartTime, long RssPages);

/// <summary>One process at one reading.</summary>
public sealed record ProcEntry(ProcStat Stat, int? Uid, long? ReadBytes, long? WriteBytes, string Command);

/// <summary>Every process at one moment, with the host's CPU counters from <c>/proc/stat</c>.</summary>
public sealed record ProcSnapshot(DateTime AtUtc, ulong TotalTicks, ulong IdleTicks, IReadOnlyList<ProcEntry> Processes);

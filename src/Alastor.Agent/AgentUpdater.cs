using System.Runtime.InteropServices;
using System.Security.Cryptography;
using System.Text.Json;
using Alastor.Core.Contracts;
using Alastor.Core.Events;
using Alastor.Core.Platform;
using Alastor.Core.Policy;

namespace Alastor.Agent;

/// <summary>Where the running agent binary and its state live. Tests point both at a temp directory.</summary>
public sealed record AgentUpdaterPaths(string BinaryPath, string StateDir)
{
    public string NewBinary => BinaryPath + ".new";
    public string PreviousBinary => BinaryPath + ".prev";
    public string PendingFile => Path.Combine(StateDir, "update.json");
}

/// <summary>
/// Updates the agent to the version its server ships, and undoes that if the new version doesn't come up:
/// <list type="number">
/// <item>Download <c>/install/agent/alastor-agent-linux-{arch}</c> next to the running binary, check it against the server's
/// <c>SHA256SUMS</c>, and run its <c>version</c> command, which must print the target version.</item>
/// <item>Keep the running binary as <c>.prev</c>, move the new one into place (atomic, same directory), write
/// <c>update.json</c>, and exit; systemd (<c>Restart=always</c>) starts the new binary.</item>
/// <item>The new binary counts its starts (<see cref="OnStartup"/>). Its first successful heartbeat confirms the update.
/// Crashing more than <see cref="MaxStarts"/> times, or the watchdog, puts <c>.prev</c> back and exits again.</item>
/// <item>The old binary, back in place, reports the failed version once and won't retry it on schedule.</item>
/// </list>
/// Only ever upgrades on its own; a forced update from the dashboard may reinstall or retry a failed version.
/// </summary>
public sealed class AgentUpdater(ServerClient server, ICommandRunner runner, IStateStore state, TimeProvider time, AgentUpdaterPaths paths, string currentVersion,
    ILogger<AgentUpdater> logger)
{
    public const int MaxStarts = 3;
    public const string ScheduleKey = "agent.updateSchedule";
    /// <summary>A newly updated agent that keeps failing to talk to the server for this long rolls back.</summary>
    public static readonly TimeSpan Watchdog = TimeSpan.FromMinutes(10);

    private const string StateLastAttempt = "agent.update.lastAttemptUtc";
    private const string StateFailedVersion = "agent.update.failedVersion";
    private static readonly CommandOptions VersionCheck = new() { Timeout = TimeSpan.FromSeconds(30) };

    private readonly DateTime _startedAt = time.GetUtcNow().UtcDateTime;

    /// <summary>The update this process is the result of, until its first heartbeat confirms it.</summary>
    public PendingAgentUpdate? Pending { get; private set; } = Read(paths.PendingFile);

    public enum StartupOutcome { None, Pending, RolledBack, ExitForRollback }

    /// <summary>
    /// Runs first thing in <c>alastor-agent run</c>, before anything that could crash. A new binary that keeps getting
    /// restarted without ever confirming puts the previous one back; the caller then exits so systemd starts it.
    /// </summary>
    public static StartupOutcome OnStartup(AgentUpdaterPaths paths, string currentVersion)
    {
        if (Read(paths.PendingFile) is not { } pending) return StartupOutcome.None;
        if (pending.Status == PendingAgentUpdate.StatusRolledBack) return StartupOutcome.RolledBack;
        if (pending.To != currentVersion)
        {
            // The old binary is running although the swap was recorded (restored by hand, or the move never happened).
            Write(paths.PendingFile, pending with { Status = PendingAgentUpdate.StatusRolledBack, Error = $"started as {currentVersion}, not {pending.To}" });
            return StartupOutcome.RolledBack;
        }
        var starts = pending.Starts + 1;
        if (starts <= MaxStarts)
        {
            Write(paths.PendingFile, pending with { Starts = starts });
            return StartupOutcome.Pending;
        }
        return RollBack(paths, pending, $"{currentVersion} failed to start {MaxStarts} times") ? StartupOutcome.ExitForRollback : StartupOutcome.Pending;
    }

    /// <summary>Puts <c>.prev</c> back in place and records why. False when there is no previous binary to go back to.</summary>
    private static bool RollBack(AgentUpdaterPaths paths, PendingAgentUpdate pending, string reason)
    {
        if (!File.Exists(paths.PreviousBinary)) return false;
        File.Copy(paths.PreviousBinary, paths.NewBinary, overwrite: true);
        File.Move(paths.NewBinary, paths.BinaryPath, overwrite: true);
        Write(paths.PendingFile, pending with { Status = PendingAgentUpdate.StatusRolledBack, Error = reason });
        return true;
    }

    /// <summary>The watchdog's rollback: the new version runs but never got a heartbeat through. True when the caller should exit.</summary>
    public bool RollBackIfStuck(DateTime nowUtc, int failedHeartbeats)
    {
        if (Pending is not { Status: PendingAgentUpdate.StatusPending } pending || failedHeartbeats == 0 || nowUtc - _startedAt < Watchdog) return false;
        logger.LogError("Agent {Version} has not reached the server since the update ({Failures} failed heartbeats); restoring {Previous}", currentVersion, failedHeartbeats, pending.From);
        return RollBack(paths, pending, $"{currentVersion} could not talk to the server for {Watchdog.TotalMinutes:0} minutes");
    }

    /// <summary>
    /// After a successful heartbeat: confirms the update this process came from, or reports the one that was rolled back.
    /// Returns the event to send, if any.
    /// </summary>
    public async Task<SecurityEvent?> OnHeartbeatAsync(CancellationToken ct)
    {
        if (Pending is not { } pending) return null;
        Pending = null;
        File.Delete(paths.PendingFile);
        if (pending.Status == PendingAgentUpdate.StatusPending)
        {
            logger.LogInformation("Agent updated from {From} to {To}", pending.From, pending.To);
            return Event(EventKinds.AgentUpdated, Severity.Info, $"Agent updated from {pending.From} to {pending.To}", pending.To);
        }
        // Don't retry the same version on schedule; the dashboard's "Update agent" still can.
        await state.SetAsync(StateFailedVersion, pending.To, ct);
        logger.LogWarning("Agent update to {To} was rolled back: {Error}", pending.To, pending.Error);
        return Event(EventKinds.AgentUpdateFailed, Severity.High,
            $"Agent update to {pending.To} was rolled back to {pending.From}: {pending.Error}. It won't be retried automatically; use \"Update agent\" to try again.", pending.To);
    }

    /// <summary>Whether to update now on schedule: a newer server version, auto-update on, schedule due, not a version that already failed.</summary>
    public bool IsDue(string? targetVersion, PolicyDocument? policy, DateTime nowUtc, TimeSpan spread)
    {
        if (policy is null || targetVersion is null || Pending is not null) return false;
        if (policy.Agent?.AutoUpdate == false) return false;
        if (!Versions.IsNewer(currentVersion, targetVersion) || state.Get(StateFailedVersion) == targetVersion) return false;
        var schedule = ScheduleDefaults.For(policy, ScheduleKey);
        var last = DateTime.TryParse(state.Get(StateLastAttempt), System.Globalization.CultureInfo.InvariantCulture, System.Globalization.DateTimeStyles.RoundtripKind, out var l) ? l : (DateTime?)null;
        return !schedule.IsDisabled && schedule.IsDue(last, last ?? _startedAt, nowUtc, TimeZoneInfo.Local, spread);
    }

    public sealed record Result(bool Success, string Message, SecurityEvent? Event);

    /// <summary>
    /// Downloads, checks and installs <paramref name="targetVersion"/>. On success the caller exits so systemd starts the
    /// new binary. On failure nothing on disk has changed except a removed <c>.new</c>.
    /// </summary>
    public async Task<Result> UpdateAsync(string targetVersion, bool force, CancellationToken ct)
    {
        await state.SetAsync(StateLastAttempt, time.GetUtcNow().UtcDateTime.ToString("O"), ct);
        if (!Versions.IsRelease(targetVersion)) return Fail(targetVersion, $"The server offers no agent release (version '{targetVersion}').", report: false);
        if (!force && !Versions.IsNewer(currentVersion, targetVersion))
            return new Result(true, $"Agent {currentVersion} is already up to date (server ships {targetVersion}).", null);
        if (Pending is not null) return Fail(targetVersion, "An update is still being confirmed; try again after the next heartbeat.", report: false);
        // `dotnet run` and similar: there is no installed single-file binary to replace.
        if (!Path.GetFileName(paths.BinaryPath).StartsWith("alastor-agent", StringComparison.Ordinal))
            return Fail(targetVersion, $"This agent runs from {paths.BinaryPath}, not an installed alastor-agent binary; update it with the installer.", report: false);

        var asset = RuntimeInformation.OSArchitecture switch
        {
            Architecture.X64 => "alastor-agent-linux-x64",
            Architecture.Arm64 => "alastor-agent-linux-arm64",
            _ => null,
        };
        if (asset is null) return Fail(targetVersion, $"No agent build for {RuntimeInformation.OSArchitecture}.");
        try
        {
            logger.LogInformation("Updating agent {Current} to {Target}", currentVersion, targetVersion);
            var sums = await server.GetInstallTextAsync("SHA256SUMS", ct);
            var want = sums is null ? null : ExpectedHash(sums, asset);
            if (want is null) return Fail(targetVersion, $"The server publishes no checksum for {asset}.");
            await server.DownloadInstallFileAsync(asset, paths.NewBinary, ct);
            string got;
            await using (var file = File.OpenRead(paths.NewBinary)) got = Convert.ToHexString(await SHA256.HashDataAsync(file, ct));
            if (!got.Equals(want, StringComparison.OrdinalIgnoreCase)) return Fail(targetVersion, $"Checksum mismatch for {asset}.");
            if (!OperatingSystem.IsWindows()) File.SetUnixFileMode(paths.NewBinary, (UnixFileMode)0b111_101_101); // 755
            var v = await runner.RunAsync(paths.NewBinary, ["version"], VersionCheck, ct);
            if (!v.Success) return Fail(targetVersion, $"The downloaded agent doesn't run on this host: {Tail(v.CombinedOutput)}");
            if (v.StdOut.Trim() != targetVersion) return Fail(targetVersion, $"The downloaded agent is version '{Tail(v.StdOut)}', expected {targetVersion}.");

            File.Copy(paths.BinaryPath, paths.PreviousBinary, overwrite: true);
            File.Move(paths.NewBinary, paths.BinaryPath, overwrite: true);
            var pending = new PendingAgentUpdate(currentVersion, targetVersion, time.GetUtcNow().UtcDateTime, 0, PendingAgentUpdate.StatusPending);
            Write(paths.PendingFile, pending);
            Pending = pending;
            logger.LogInformation("Installed agent {Target}; restarting into it (the previous binary is kept as {Prev})", targetVersion, paths.PreviousBinary);
            return new Result(true, $"Installed agent {targetVersion}; restarting into it.",
                Event(EventKinds.AgentUpdating, Severity.Info, $"Updating the agent from {currentVersion} to {targetVersion}; it restarts now.", targetVersion));
        }
        catch (Exception ex) when (ex is HttpRequestException or IOException or UnauthorizedAccessException or TaskCanceledException && !ct.IsCancellationRequested)
        {
            return Fail(targetVersion, ex.Message);
        }
        finally
        {
            if (Pending is null) TryDelete(paths.NewBinary);
        }
    }

    /// <summary>The hash for <paramref name="name"/> in a <c>sha256sum</c> listing (<c>hash  name</c> or <c>hash *name</c>).</summary>
    public static string? ExpectedHash(string sums, string name) =>
        sums.Split('\n').Select(l => l.Trim().Split((char[]?)null, 2, StringSplitOptions.RemoveEmptyEntries))
            .Where(p => p.Length == 2 && p[1].TrimStart('*') == name && p[0].Length == 64)
            .Select(p => p[0]).FirstOrDefault();

    private Result Fail(string target, string message, bool report = true)
    {
        logger.LogWarning("Agent update to {Target} failed: {Error}", target, message);
        return new Result(false, message, report ? Event(EventKinds.AgentUpdateFailed, Severity.Medium, $"Agent update to {target} failed: {message}", target) : null);
    }

    private SecurityEvent Event(string kind, Severity severity, string message, string target) => new()
    {
        Id = Guid.NewGuid(),
        OccurredAt = time.GetUtcNow().UtcDateTime,
        Capability = Capability.Agent,
        Severity = severity,
        SourceTool = "alastor-agent",
        Kind = kind,
        Subject = target,
        Message = message,
        Metadata = new Dictionary<string, string> { ["from"] = currentVersion, ["to"] = target },
    };

    private static PendingAgentUpdate? Read(string path)
    {
        try
        {
            return File.Exists(path) ? JsonSerializer.Deserialize(File.ReadAllText(path), AgentJsonContext.Default.PendingAgentUpdate) : null;
        }
        catch (JsonException) { return null; }
    }

    private static void Write(string path, PendingAgentUpdate pending)
    {
        Directory.CreateDirectory(Path.GetDirectoryName(path)!);
        var tmp = path + ".tmp";
        File.WriteAllText(tmp, JsonSerializer.Serialize(pending, AgentJsonContext.Default.PendingAgentUpdate));
        File.Move(tmp, path, overwrite: true);
    }

    private static void TryDelete(string path)
    {
        try { File.Delete(path); } catch (IOException) { } catch (UnauthorizedAccessException) { }
    }

    private static string Tail(string s)
    {
        s = s.Trim();
        return s.Length <= 200 ? s : "…" + s[^200..];
    }
}

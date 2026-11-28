using System.Security.Claims;
using System.Text.Json;
using Microsoft.EntityFrameworkCore;
using Alastor.Core.Contracts;
using Alastor.Core.Policy;
using Alastor.Core.Updates;
using Alastor.Server.Auth;
using Alastor.Server.Data;
using Alastor.Server.Services;

namespace Alastor.Server.Endpoints;

/// <summary>
/// Reports from agents' scheduled jobs (update checks, CVE scans, Lynis audits, network checks). The
/// server keeps the latest report per host and kind, plus summary columns on the host for list views.
/// </summary>
public static class ReportEndpoints
{
    public sealed record ScheduleDto(string Key, string Value, bool IsDefault);

    public sealed record HostUpdatesDto(
        Guid HostId,
        string HostName,
        UpdatesReport? Report,
        bool? LastCheckSucceeded,
        string? LastCheckError,
        DateTime? CheckedAt,
        IReadOnlyList<ScheduleDto> Schedules)
    {
        /// <summary>What "Upgrade all" runs on this host, as an operator would type it; null until the host reported its package manager.</summary>
        public string? UpgradeCommand { get; init; }
        /// <summary>The effective updates.autoremove.</summary>
        public bool Autoremove { get; init; } = true;
    }

    public sealed record FleetUpdatesRow(Guid HostId, string Name, bool Online, string? GroupName, int? Pending, int? Security, bool RebootRequired, DateTime? CheckedAt,
        DateTime? LastAppliedAt, bool? LastApplySucceeded, string? LastCheckError);

    /// <param name="Mode"><c>security</c> (default): install security updates. <c>all</c>: "Upgrade all", every pending update plus autoremove.</param>
    public sealed record ApplyRequest(List<Guid> HostIds, string? Mode = null);

    public static void MapReportEndpoints(this IEndpointRouteBuilder app)
    {
        app.MapPost("/api/agent/reports", Receive).WithTags("Agent").RequireAuthorization(AuthPolicies.Agent);

        var g = app.MapGroup("/api").WithTags("Updates").RequireAuthorization(AuthPolicies.Reader);

        g.MapGet("/hosts/{id:guid}/updates", async (Guid id, AlastorDbContext db, PolicyService policies, CancellationToken ct) =>
        {
            var h = await db.Hosts.AsNoTracking().FirstOrDefaultAsync(x => x.Id == id, ct);
            if (h is null) return Results.NotFound();
            var row = await db.HostReports.AsNoTracking().FirstOrDefaultAsync(r => r.HostId == id && r.Kind == "updates", ct);
            var report = row is null ? null : JsonSerializer.Deserialize(row.Json, AgentJsonContext.Default.AgentReport);
            var eff = await policies.GetEffectiveAsync(id, ct);
            var schedules = ScheduleDefaults.Resolve(eff.Document).Where(s => s.Path.StartsWith("updates.", StringComparison.Ordinal))
                .Select(s => new ScheduleDto(s.Path, s.Value, s.IsDefault)).ToList();
            var autoremove = eff.Document.Updates?.Autoremove ?? true;
            return Results.Ok(new HostUpdatesDto(h.Id, h.Name, report?.Updates, row?.Success, row?.Error, row?.FinishedAt, schedules)
            {
                UpgradeCommand = report?.Updates?.Manager is { } m ? Alastor.Core.Software.PackageCommands.DisplayUpgradeAll(m, autoremove) : null,
                Autoremove = autoremove,
            });
        });

        g.MapGet("/updates", async (AlastorDbContext db, CancellationToken ct) =>
        {
            var hosts = await db.Hosts.AsNoTracking().Include(h => h.Group).OrderBy(h => h.Name).ToListAsync(ct);
            var reports = await db.HostReports.AsNoTracking().Where(r => r.Kind == "updates").ToDictionaryAsync(r => r.HostId, ct);
            return hosts.Select(h =>
            {
                var r = reports.GetValueOrDefault(h.Id);
                var apply = r is null ? null : JsonSerializer.Deserialize(r.Json, AgentJsonContext.Default.AgentReport)?.Updates?.LastApply;
                return new FleetUpdatesRow(h.Id, h.Name, h.IsOnline, h.Group?.Name, h.PendingUpdates, h.SecurityUpdates, h.RebootRequired, h.UpdatesCheckedAt,
                    apply?.AtUtc, apply?.Success, r is { Success: false } ? r.Error : null);
            }).ToList();
        });

        // "Apply now" / "Upgrade all" for several hosts at once: one run-job command each.
        g.MapPost("/updates/apply", async (ApplyRequest req, ClaimsPrincipal user, AlastorDbContext db, CommandService commands, CancellationToken ct) =>
        {
            var job = (req.Mode ?? UpdateScopes.Security) switch
            {
                UpdateScopes.Security => UpdatesIntegration.ApplyJob,
                UpdateScopes.All => UpdatesIntegration.UpgradeJob,
                _ => null,
            };
            if (job is null) return Results.ValidationProblem(new Dictionary<string, string[]> { ["mode"] = ["Use \"security\" or \"all\"."] });
            var ids = await db.Hosts.Where(h => req.HostIds.Contains(h.Id)).Select(h => h.Id).ToListAsync(ct);
            if (ids.Count == 0) return Results.ValidationProblem(new Dictionary<string, string[]> { ["hostIds"] = ["No known host selected."] });
            db.Audit.Add(new AuditEntry { Actor = user.Actor(), Action = job, Target = string.Join(",", ids), Details = $"{ids.Count} host(s)" });
            var cmds = await commands.QueueAsync(ids, AgentCommandTypes.RunJob, new() { ["job"] = job }, user.Actor(), ct);
            return Results.Accepted(value: cmds.Select(Dto.Command).ToList());
        }).RequireAuthorization(AuthPolicies.Admin);
    }

    private static async Task<IResult> Receive(AgentReport report, ClaimsPrincipal user, AlastorDbContext db, PolicyService policies, DashboardNotifier notifier,
        Services.Vulnerabilities.VulnerabilityService vulnerabilities, Services.Hardening.HardeningService hardening,
        Services.Network.NetworkService network, Services.Malware.MalwareService malware, Services.Integrity.IntegrityService integrity,
        Services.Software.SoftwareService software, Services.Storage.StorageService storage, Services.Access.SshKeysService sshKeys,
        HostStateService hostState, TimeProvider time, CancellationToken ct)
    {
        var hostId = user.HostId();
        IResult result;
        if (report.SshKeys is not null || report.JobId.StartsWith("access.", StringComparison.Ordinal))
        {
            if (report.SshKeys is { } k && Services.Access.SshKeysService.IsTooLarge(k))
                return Results.Problem("Report too large.", statusCode: 413);
            await sshKeys.ReceiveAsync(hostId, report, ct);
            var eff = await policies.GetEffectiveAsync(hostId, ct);
            await notifier.HostUpdatedAsync(await HostEndpoints.SummaryAsync(db, hostId, eff.Revision, ct), ct);
            return Results.NoContent();
        }
        if (report.Storage is not null || report.JobId.StartsWith("storage.", StringComparison.Ordinal))
        {
            if (report.Storage is { } st && Services.Storage.StorageService.IsTooLarge(st))
                return Results.Problem("Report too large.", statusCode: 413);
            await storage.ReceiveAsync(hostId, report, ct);
            var eff = await policies.GetEffectiveAsync(hostId, ct);
            await notifier.HostUpdatedAsync(await HostEndpoints.SummaryAsync(db, hostId, eff.Revision, ct), ct);
            return Results.NoContent();
        }
        if (report.Software is not null || report.JobId.StartsWith("software.", StringComparison.Ordinal))
        {
            if (report.Software?.Packages.Count > Alastor.Core.Software.SoftwareIntegration.MaxPackages)
                return Results.Problem("Too many packages.", statusCode: 413);
            await software.ReceiveAsync(hostId, report, ct);
            var eff = await policies.GetEffectiveAsync(hostId, ct);
            await notifier.HostUpdatedAsync(await HostEndpoints.SummaryAsync(db, hostId, eff.Revision, ct), ct);
            return Results.NoContent();
        }
        // Before the ClamAV branch, which takes every other malware.* job.
        if (report.Integrity is not null || report.Rootkit is not null || report.JobId.StartsWith("integrity.", StringComparison.Ordinal)
            || report.JobId.StartsWith("malware.rootkits", StringComparison.Ordinal))
        {
            if (report.Integrity?.Changes.Count > Alastor.Core.Integrity.AideIntegration.MaxChanges || report.Rootkit?.Warnings.Count > 500)
                return Results.Problem("Report too large.", statusCode: 413);
            await integrity.ReceiveAsync(hostId, report, ct);
            var eff = await policies.GetEffectiveAsync(hostId, ct);
            await notifier.HostUpdatedAsync(await HostEndpoints.SummaryAsync(db, hostId, eff.Revision, ct), ct);
            result = Results.NoContent();
        }
        else result = await ReceiveCoreAsync(hostId, report, db, policies, notifier, vulnerabilities, hardening, network, malware, time, ct);
        if (result is IStatusCodeHttpResult { StatusCode: 204 }) await hostState.ChangedAsync(hostId, ct);
        return result;
    }

    private static async Task<IResult> ReceiveCoreAsync(Guid hostId, AgentReport report, AlastorDbContext db, PolicyService policies, DashboardNotifier notifier,
        Services.Vulnerabilities.VulnerabilityService vulnerabilities, Services.Hardening.HardeningService hardening,
        Services.Network.NetworkService network, Services.Malware.MalwareService malware, TimeProvider time, CancellationToken ct)
    {
        if (report.Malware is not null || report.JobId.StartsWith("malware.", StringComparison.Ordinal))
        {
            if (report.Malware is { } m && (m.Findings.Count > Alastor.Core.Malware.ClamAvIntegration.MaxFindings || m.ErrorSamples.Count > 100 || m.Paths.Count > 200))
                return Results.Problem("Report too large.", statusCode: 413);
            await malware.ReceiveAsync(hostId, report, ct);
            var eff = await policies.GetEffectiveAsync(hostId, ct);
            await notifier.HostUpdatedAsync(await HostEndpoints.SummaryAsync(db, hostId, eff.Revision, ct), ct);
            return Results.NoContent();
        }
        if (report.Vulnerabilities is not null || report.JobId.StartsWith("vulnerabilities.", StringComparison.Ordinal))
        {
            if (report.Vulnerabilities?.Findings.Count > Alastor.Core.Vulnerabilities.VulnerabilityIntegration.MaxFindings)
                return Results.Problem("Too many findings.", statusCode: 413);
            await vulnerabilities.ReceiveAsync(hostId, report, ct);
            var eff = await policies.GetEffectiveAsync(hostId, ct);
            await notifier.HostUpdatedAsync(await HostEndpoints.SummaryAsync(db, hostId, eff.Revision, ct), ct);
            return Results.NoContent();
        }
        if (report.Hardening is not null || report.JobId.StartsWith("hardening.", StringComparison.Ordinal))
        {
            if (report.Hardening?.Items.Count > Services.Hardening.HardeningService.MaxItems * 2)
                return Results.Problem("Too many items.", statusCode: 413);
            await hardening.ReceiveAsync(hostId, report, ct);
            var eff = await policies.GetEffectiveAsync(hostId, ct);
            await notifier.HostUpdatedAsync(await HostEndpoints.SummaryAsync(db, hostId, eff.Revision, ct), ct);
            return Results.NoContent();
        }
        if (report.Network is not null || report.JobId.StartsWith("network.", StringComparison.Ordinal))
        {
            if (report.Network is { } n && (n.Addresses.Count > 1000 || n.Ssh?.Listeners.Count > 1000))
                return Results.Problem("Report too large.", statusCode: 413);
            await network.ReceiveAsync(hostId, report, ct);
            var eff = await policies.GetEffectiveAsync(hostId, ct);
            await notifier.HostUpdatedAsync(await HostEndpoints.SummaryAsync(db, hostId, eff.Revision, ct), ct);
            return Results.NoContent();
        }
        var kind = report.Updates is not null || report.JobId.StartsWith("updates.", StringComparison.Ordinal) ? "updates" : null;
        if (kind is null) return Results.Problem($"Unknown report '{report.JobId}'.", statusCode: 400);

        var json = JsonSerializer.Serialize(report, AgentJsonContext.Default.AgentReport);
        if (json.Length > 4_000_000) return Results.Problem("Report too large.", statusCode: 413);
        var row = await db.HostReports.FirstOrDefaultAsync(r => r.HostId == hostId && r.Kind == kind, ct);
        if (row is null) db.HostReports.Add(row = new HostReport { HostId = hostId, Kind = kind, JobId = report.JobId, Json = json });
        // A failed check still carries the last good package list; keep showing it, with the error.
        row.JobId = report.JobId;
        row.Json = json;
        row.Success = report.Success;
        row.Error = report.Error;
        row.StartedAt = report.StartedAtUtc;
        row.FinishedAt = report.FinishedAtUtc;
        row.ReceivedAt = time.GetUtcNow().UtcDateTime;

        var host = await db.Hosts.FirstAsync(h => h.Id == hostId, ct);
        if (report.Updates is { } u)
        {
            host.PendingUpdates = u.Pending;
            host.SecurityUpdates = u.Security;
            host.RebootRequired = u.RebootRequired;
            host.ServicesNeedingRestart = u.RestartServices?.Take(50).ToList();
            if (report.Success) host.UpdatesCheckedAt = report.FinishedAtUtc;
        }
        await db.SaveChangesAsync(ct);
        var effective = await policies.GetEffectiveAsync(hostId, ct);
        await notifier.HostUpdatedAsync(await HostEndpoints.SummaryAsync(db, hostId, effective.Revision, ct), ct);
        return Results.NoContent();
    }
}

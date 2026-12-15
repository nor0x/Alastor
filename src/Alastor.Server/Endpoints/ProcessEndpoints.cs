using System.Security.Claims;
using System.Text.Json;
using Microsoft.EntityFrameworkCore;
using Alastor.Core.Contracts;
using Alastor.Core.Processes;
using Alastor.Server.Auth;
using Alastor.Server.Data;
using Alastor.Server.Services;

namespace Alastor.Server.Endpoints;

/// <summary>
/// On-demand process recordings (a top-style view). The dashboard asks the agent to record for a few seconds
/// (<c>process-sample</c>); the result comes back in the command's result detail, so nothing new is stored. Admin only,
/// reads included: command lines can carry secrets.
/// </summary>
public static class ProcessEndpoints
{
    public sealed record SampleRequest(int? Seconds);
    public sealed record SampleResultDto(Guid CommandId, CommandStatus Status, string? Message, DateTime CreatedAt, DateTime? CompletedAt, int Seconds, ProcessSample? Sample);

    public static void MapProcessEndpoints(this IEndpointRouteBuilder app)
    {
        var g = app.MapGroup("/api/hosts/{id:guid}/processes").WithTags("Processes").RequireAuthorization(AuthPolicies.Admin);

        g.MapPost("/sample", async (Guid id, SampleRequest req, AlastorDbContext db, CommandService commands, ClaimsPrincipal user, CancellationToken ct) =>
        {
            var seconds = req.Seconds ?? ProcessSampler.DefaultSeconds;
            if (seconds is < ProcessSampler.MinSeconds or > ProcessSampler.MaxSeconds)
                return Results.ValidationProblem(new Dictionary<string, string[]> { ["seconds"] = [$"Record for {ProcessSampler.MinSeconds} to {ProcessSampler.MaxSeconds} seconds."] });
            var online = await db.Hosts.Where(h => h.Id == id).Select(h => (bool?)h.IsOnline).FirstOrDefaultAsync(ct);
            if (online is null) return Results.NotFound();
            // A recording only means something now; don't leave one queued for whenever the host comes back.
            if (online == false) return Results.Problem("The host is offline. Record processes once it's back online.", statusCode: 409);
            var cmds = await commands.QueueAsync([id], AgentCommandTypes.ProcessSample, new() { ["seconds"] = seconds.ToString(System.Globalization.CultureInfo.InvariantCulture) }, user.Actor(), ct);
            return Results.Accepted(value: Dto.Command(cmds[0]));
        });

        g.MapGet("/latest", async (Guid id, AlastorDbContext db, CancellationToken ct) =>
        {
            var cmd = await db.Commands.AsNoTracking()
                .Where(c => c.HostId == id && c.Type == AgentCommandTypes.ProcessSample && c.Status == CommandStatus.Succeeded && c.ResultDetail != null)
                .OrderByDescending(c => c.CreatedAt).FirstOrDefaultAsync(ct);
            return cmd is null ? Results.NoContent() : Results.Ok(ToDto(cmd));
        });

        g.MapGet("/{commandId:guid}", async (Guid id, Guid commandId, AlastorDbContext db, CancellationToken ct) =>
        {
            var cmd = await db.Commands.AsNoTracking().FirstOrDefaultAsync(c => c.Id == commandId && c.HostId == id && c.Type == AgentCommandTypes.ProcessSample, ct);
            return cmd is null ? Results.NotFound() : Results.Ok(ToDto(cmd));
        });
    }

    private static SampleResultDto ToDto(HostCommand cmd)
    {
        ProcessSample? sample = null;
        try { sample = cmd.ResultDetail is null ? null : JsonSerializer.Deserialize(cmd.ResultDetail, AgentJsonContext.Default.ProcessSample); }
        catch (JsonException) { }
        var seconds = int.TryParse(cmd.Payload.GetValueOrDefault("seconds"), out var s) ? s : ProcessSampler.DefaultSeconds;
        return new SampleResultDto(cmd.Id, cmd.Status, cmd.ResultMessage, cmd.CreatedAt, cmd.CompletedAt, seconds, sample);
    }
}

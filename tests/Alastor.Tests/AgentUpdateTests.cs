using System.Net;
using System.Net.Http.Headers;
using System.Net.Http.Json;
using System.Runtime.InteropServices;
using System.Security.Cryptography;
using System.Text;
using System.Text.Json;
using Microsoft.AspNetCore.Mvc.Testing;
using Microsoft.Extensions.Logging.Abstractions;
using Alastor.Agent;
using Alastor.Core.Contracts;
using Alastor.Core.Events;
using Alastor.Core.Platform;
using Alastor.Core.Policy;
using Alastor.Server.Services;

namespace Alastor.Tests;

[System.Runtime.Versioning.SupportedOSPlatform("linux")] // the agent assembly's marker; the updater's file handling runs anywhere
public sealed class AgentUpdaterTests : IDisposable
{
    private static readonly string Asset = RuntimeInformation.OSArchitecture == Architecture.Arm64 ? "alastor-agent-linux-arm64" : "alastor-agent-linux-x64";
    private static readonly byte[] NewBinary = Encoding.UTF8.GetBytes("new agent 0.3.0");

    private readonly string _dir = Path.Combine(Path.GetTempPath(), "alastor-update-" + Guid.NewGuid().ToString("N"));
    private readonly AgentUpdaterPaths _paths;
    private readonly FakeCommandRunner _runner = new();
    private readonly InMemoryStateStore _state = new();
    private readonly Clock _time = new(new DateTimeOffset(2026, 11, 28, 10, 0, 0, TimeSpan.Zero));
    private readonly Dictionary<string, byte[]> _files = new(StringComparer.Ordinal);
    private int _downloads;

    public AgentUpdaterTests()
    {
        Directory.CreateDirectory(_dir);
        _paths = new AgentUpdaterPaths(Path.Combine(_dir, "alastor-agent"), Path.Combine(_dir, "state"));
        File.WriteAllText(_paths.BinaryPath, "old agent 0.2.0");
        _files[Asset] = NewBinary;
        _files["SHA256SUMS"] = Encoding.UTF8.GetBytes($"{Convert.ToHexStringLower(SHA256.HashData(NewBinary))}  {Asset}\n");
        _runner.On($"{_paths.NewBinary} version", "0.3.0\n");
    }

    public void Dispose()
    {
        try { Directory.Delete(_dir, true); } catch (IOException) { }
    }

    private AgentUpdater Updater(string current = "0.2.0")
    {
        var http = new HttpClient(new Handler(this)) { BaseAddress = new Uri("http://server/") };
        return new AgentUpdater(new ServerClient(http), _runner, _state, _time, _paths, current, NullLogger<AgentUpdater>.Instance);
    }

    private sealed class Handler(AgentUpdaterTests t) : HttpMessageHandler
    {
        protected override Task<HttpResponseMessage> SendAsync(HttpRequestMessage request, CancellationToken ct)
        {
            var name = request.RequestUri!.AbsolutePath.Replace("/install/agent/", "");
            if (name != "SHA256SUMS") t._downloads++;
            return Task.FromResult(t._files.TryGetValue(name, out var body)
                ? new HttpResponseMessage(HttpStatusCode.OK) { Content = new ByteArrayContent(body) }
                : new HttpResponseMessage(HttpStatusCode.NotFound));
        }
    }

    private sealed class Clock(DateTimeOffset now) : TimeProvider
    {
        public DateTimeOffset Now { get; set; } = now;
        public override DateTimeOffset GetUtcNow() => Now;
    }

    private void WritePending(string to, int starts = 0, string status = PendingAgentUpdate.StatusPending)
    {
        Directory.CreateDirectory(_paths.StateDir);
        File.WriteAllText(_paths.PendingFile, JsonSerializer.Serialize(new PendingAgentUpdate("0.2.0", to, _time.Now.UtcDateTime, starts, status), AgentJsonContext.Default.PendingAgentUpdate));
    }

    private PendingAgentUpdate ReadPending() =>
        JsonSerializer.Deserialize(File.ReadAllText(_paths.PendingFile), AgentJsonContext.Default.PendingAgentUpdate)!;

    [Fact]
    public async Task Update_swaps_in_a_checked_binary_and_keeps_the_old_one()
    {
        var u = Updater();
        var r = await u.UpdateAsync("0.3.0", force: false, default);

        Assert.True(r.Success, r.Message);
        Assert.Equal(NewBinary, await File.ReadAllBytesAsync(_paths.BinaryPath));
        Assert.Equal("old agent 0.2.0", await File.ReadAllTextAsync(_paths.PreviousBinary));
        Assert.False(File.Exists(_paths.NewBinary));
        Assert.Equal(("0.2.0", "0.3.0", 0, PendingAgentUpdate.StatusPending), (ReadPending().From, ReadPending().To, ReadPending().Starts, ReadPending().Status));
        Assert.NotNull(u.Pending);
        Assert.Equal(EventKinds.AgentUpdating, r.Event!.Kind);
    }

    [Fact]
    public async Task A_bad_checksum_or_version_leaves_the_running_binary_alone()
    {
        _files[Asset] = Encoding.UTF8.GetBytes("tampered");
        var bad = await Updater().UpdateAsync("0.3.0", false, default);
        Assert.False(bad.Success);
        Assert.Contains("Checksum mismatch", bad.Message);
        Assert.Equal(EventKinds.AgentUpdateFailed, bad.Event!.Kind);

        _files[Asset] = NewBinary;
        _runner.On($"{_paths.NewBinary} version", "0.2.9\n");
        var wrong = await Updater().UpdateAsync("0.3.0", false, default);
        Assert.False(wrong.Success);
        Assert.Contains("expected 0.3.0", wrong.Message);

        Assert.Equal("old agent 0.2.0", await File.ReadAllTextAsync(_paths.BinaryPath));
        Assert.False(File.Exists(_paths.NewBinary));
        Assert.False(File.Exists(_paths.PreviousBinary));
        Assert.False(File.Exists(_paths.PendingFile));
    }

    [Fact]
    public async Task Only_newer_releases_are_installed_unless_forced()
    {
        var same = await Updater("0.3.0").UpdateAsync("0.3.0", false, default);
        Assert.True(same.Success);
        Assert.Null(same.Event);
        Assert.Equal(0, _downloads);

        Assert.False((await Updater().UpdateAsync("dev", true, default)).Success);
        Assert.True((await Updater("0.3.0").UpdateAsync("0.3.0", force: true, default)).Success);
        Assert.Equal(1, _downloads);
    }

    [Fact]
    public async Task Schedule_auto_update_and_failed_versions_gate_updates()
    {
        var policy = new PolicyDocument();
        var u = Updater();
        // Never tried: due right after start (plus the host's spread), like every scheduled job.
        Assert.True(u.IsDue("0.3.0", policy, _time.Now.UtcDateTime.AddMinutes(1), TimeSpan.Zero));
        Assert.False(u.IsDue("0.3.0", policy, _time.Now.UtcDateTime.AddMinutes(1), TimeSpan.FromMinutes(20)));
        // After an attempt (this one fails its checksum), the next waits for the interval.
        _files[Asset] = Encoding.UTF8.GetBytes("tampered");
        await u.UpdateAsync("0.3.0", false, default);
        Assert.False(u.IsDue("0.3.0", policy, _time.Now.UtcDateTime.AddMinutes(30), TimeSpan.Zero));
        Assert.True(u.IsDue("0.3.0", policy, _time.Now.UtcDateTime.AddHours(2), TimeSpan.Zero));
        Assert.False(u.IsDue("0.2.0", policy, _time.Now.UtcDateTime.AddHours(2), TimeSpan.Zero));
        Assert.False(Updater("dev").IsDue("0.3.0", policy, _time.Now.UtcDateTime.AddHours(2), TimeSpan.Zero));
        Assert.False(u.IsDue(null, policy, _time.Now.UtcDateTime.AddHours(2), TimeSpan.Zero));
        Assert.False(u.IsDue("0.3.0", new PolicyDocument { Agent = new AgentPolicy { AutoUpdate = false } }, _time.Now.UtcDateTime.AddHours(2), TimeSpan.Zero));
        Assert.False(u.IsDue("0.3.0", new PolicyDocument { Agent = new AgentPolicy { UpdateSchedule = "off" } }, _time.Now.UtcDateTime.AddHours(2), TimeSpan.Zero));
    }

    [Fact]
    public async Task A_new_binary_that_keeps_crashing_restores_the_old_one_which_reports_it()
    {
        await Updater().UpdateAsync("0.3.0", false, default);

        // systemd restarts the new binary; each start counts until the limit.
        for (var i = 0; i < AgentUpdater.MaxStarts; i++)
            Assert.Equal(AgentUpdater.StartupOutcome.Pending, AgentUpdater.OnStartup(_paths, "0.3.0"));
        Assert.Equal(AgentUpdater.StartupOutcome.ExitForRollback, AgentUpdater.OnStartup(_paths, "0.3.0"));
        Assert.Equal("old agent 0.2.0", await File.ReadAllTextAsync(_paths.BinaryPath));
        Assert.Equal(PendingAgentUpdate.StatusRolledBack, ReadPending().Status);

        // The old binary is back: it reports the failure once and skips that version on schedule.
        Assert.Equal(AgentUpdater.StartupOutcome.RolledBack, AgentUpdater.OnStartup(_paths, "0.2.0"));
        var old = Updater();
        var e = await old.OnHeartbeatAsync(default);
        Assert.Equal(EventKinds.AgentUpdateFailed, e!.Kind);
        Assert.Equal(Severity.High, e.Severity);
        Assert.Contains("failed to start 3 times", e.Message);
        Assert.False(File.Exists(_paths.PendingFile));
        Assert.Null(await old.OnHeartbeatAsync(default));
        Assert.False(old.IsDue("0.3.0", new PolicyDocument(), _time.Now.UtcDateTime.AddHours(2), TimeSpan.Zero));
        Assert.True(old.IsDue("0.3.1", new PolicyDocument(), _time.Now.UtcDateTime.AddHours(2), TimeSpan.Zero));
    }

    [Fact]
    public async Task The_first_heartbeat_of_the_new_binary_confirms_the_update()
    {
        WritePending("0.3.0", starts: 1);
        var u = Updater("0.3.0");
        Assert.False(u.IsDue("0.3.1", new PolicyDocument(), _time.Now.UtcDateTime.AddHours(2), TimeSpan.Zero)); // not while confirming
        var e = await u.OnHeartbeatAsync(default);
        Assert.Equal(EventKinds.AgentUpdated, e!.Kind);
        Assert.Equal("Agent updated from 0.2.0 to 0.3.0", e.Message);
        Assert.False(File.Exists(_paths.PendingFile));
    }

    [Fact]
    public async Task The_watchdog_rolls_back_only_after_server_errors_for_ten_minutes()
    {
        File.WriteAllText(_paths.PreviousBinary, "old agent 0.2.0");
        File.WriteAllText(_paths.BinaryPath, "new agent 0.3.0");
        WritePending("0.3.0", starts: 1);
        var u = Updater("0.3.0");
        Assert.False(u.RollBackIfStuck(_time.Now.UtcDateTime.AddMinutes(5), failedHeartbeats: 5));
        Assert.False(u.RollBackIfStuck(_time.Now.UtcDateTime.AddMinutes(11), failedHeartbeats: 0)); // only network trouble: wait
        Assert.True(u.RollBackIfStuck(_time.Now.UtcDateTime.AddMinutes(11), failedHeartbeats: 3));
        Assert.Equal("old agent 0.2.0", await File.ReadAllTextAsync(_paths.BinaryPath));
        Assert.Contains("could not talk to the server", ReadPending().Error);
    }

    [Fact]
    public void Checksum_lines_in_both_sha256sum_formats()
    {
        var h = new string('a', 64);
        Assert.Equal(h, AgentUpdater.ExpectedHash($"{h}  alastor-agent-linux-x64\n", "alastor-agent-linux-x64"));
        Assert.Equal(h, AgentUpdater.ExpectedHash($"{new string('b', 64)}  alastor-agent-linux-arm64\r\n{h} *alastor-agent-linux-x64\r\n", "alastor-agent-linux-x64"));
        Assert.Null(AgentUpdater.ExpectedHash($"{h}  alastor-agent-linux-arm64\n", "alastor-agent-linux-x64"));
    }

    [Fact]
    public void Versions_compare_like_release_tags()
    {
        Assert.True(Versions.IsNewer("0.2.0", "0.3.0"));
        Assert.True(Versions.IsNewer("0.3.0-rc.1", "v0.3.0"));
        Assert.False(Versions.IsNewer("0.3.0", "0.3.0"));
        Assert.False(Versions.IsNewer("0.3.0", "0.2.9"));
        Assert.False(Versions.IsNewer("dev", "0.3.0"));
    }
}

public sealed class AgentReleaseTests : IDisposable
{
    private readonly string _dir = Path.Combine(Path.GetTempPath(), "alastor-release-" + Guid.NewGuid().ToString("N"));

    public AgentReleaseTests() => Directory.CreateDirectory(_dir);

    public void Dispose()
    {
        try { Directory.Delete(_dir, true); } catch (IOException) { }
    }

    [Fact]
    public void Target_version_comes_from_the_installer_and_needs_binaries_and_checksums()
    {
        File.WriteAllText(Path.Combine(_dir, "alastor-agent-linux-x64"), "x");
        File.WriteAllText(Path.Combine(_dir, "VERSION"), "0.4.0\n");
        Assert.Null(AgentReleaseService.Resolve(_dir)); // no SHA256SUMS: nothing an agent could verify

        File.WriteAllText(Path.Combine(_dir, "SHA256SUMS"), "…");
        Assert.Equal("0.4.0", AgentReleaseService.Resolve(_dir));

        File.WriteAllText(Path.Combine(_dir, "VERSION"), "dev");
        Assert.Null(AgentReleaseService.Resolve(_dir));
        Assert.Null(AgentReleaseService.Resolve(Path.Combine(_dir, "missing")));
    }
}

[Collection(ServerHostCollection.Name)]
public sealed class AgentUpdateApiTests : IClassFixture<ServerApiTests.Factory>
{
    private readonly ServerApiTests.Factory _factory;
    private static readonly JsonSerializerOptions Json = new(JsonSerializerDefaults.Web) { Converters = { new System.Text.Json.Serialization.JsonStringEnumConverter() } };

    public AgentUpdateApiTests(ServerApiTests.Factory factory) => _factory = factory;

    [Fact]
    public async Task Update_agent_queues_a_command_and_the_about_endpoint_reports_the_target()
    {
        var admin = _factory.CreateClient(new WebApplicationFactoryClientOptions { HandleCookies = true });
        (await admin.PostAsJsonAsync("/api/auth/login", new { username = "admin", password = "test-password-123" })).EnsureSuccessStatusCode();
        admin.DefaultRequestHeaders.Add("X-Alastor-Request", "1");
        var token = await (await admin.PostAsJsonAsync("/api/enrollment-tokens", new { note = "u" })).Content.ReadFromJsonAsync<JsonElement>();
        var enroll = await _factory.CreateClient().PostAsJsonAsync("/api/agent/enroll",
            new EnrollRequest(token.GetProperty("secret").GetString()!, "app-01", "Ubuntu 26.04", "ubuntu", "26.04", "x64", "0.1.0", null));
        var resp = (await enroll.Content.ReadFromJsonAsync<EnrollResponse>(Json))!;
        var agent = _factory.CreateClient();
        agent.DefaultRequestHeaders.Authorization = new AuthenticationHeaderValue("Bearer", resp.AgentSecret);

        Assert.Equal(HttpStatusCode.Accepted, (await admin.PostAsync($"/api/hosts/{resp.AgentId}/actions/update-agent", null)).StatusCode);
        var commands = await agent.GetFromJsonAsync<List<AgentCommand>>("/api/agent/commands", Json);
        Assert.Contains(commands!, c => c.Type == AgentCommandTypes.AgentUpdate);

        // The test server has no agent binaries and checksums, so it offers no version to update to.
        var about = await admin.GetFromJsonAsync<JsonElement>("/api/about/update", Json);
        Assert.True(about.TryGetProperty("agentTarget", out var target));
        Assert.Equal(JsonValueKind.Null, target.ValueKind);
    }
}

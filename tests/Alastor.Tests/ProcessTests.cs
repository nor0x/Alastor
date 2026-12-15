using System.Net;
using System.Net.Http.Headers;
using System.Net.Http.Json;
using System.Text.Json;
using Microsoft.AspNetCore.Mvc.Testing;
using Microsoft.Extensions.DependencyInjection;
using Alastor.Core.Contracts;
using Alastor.Core.Processes;
using Alastor.Server.Data;

namespace Alastor.Tests;

public class ProcessParserTests
{
    // Fields after the name: state ppid pgrp session tty tpgid flags minflt cminflt majflt cmajflt utime stime cutime
    // cstime priority nice num_threads itrealvalue starttime vsize rss ...
    private const string WeirdStat = "1234 (my (weird) proc) S 1 1234 1234 0 -1 4194560 100 0 0 0 150 50 0 0 20 0 3 0 98765 123456789 2048 18446744073709551615 1 1 0 0";

    [Fact]
    public void Stat_name_may_contain_spaces_and_parentheses()
    {
        var s = ProcessParsers.ParseStat(WeirdStat)!.Value;
        Assert.Equal(1234, s.Pid);
        Assert.Equal("my (weird) proc", s.Comm);
        Assert.Equal('S', s.State);
        Assert.Equal(1, s.PPid);
        Assert.Equal(200UL, s.CpuTicks);
        Assert.Equal(3, s.Threads);
        Assert.Equal(98765UL, s.StartTime);
        Assert.Equal(2048, s.RssPages);
    }

    [Theory]
    [InlineData("")]
    [InlineData("garbage")]
    [InlineData("12 (short) S 1 2 3")]
    public void Broken_stat_lines_are_skipped(string line) => Assert.Null(ProcessParsers.ParseStat(line));

    [Fact]
    public void Cpu_totals_and_core_count_come_from_proc_stat()
    {
        const string stat = "cpu  100 0 50 800 50 0 0 0 0 0\ncpu0 50 0 25 400 25 0 0 0 0 0\ncpu1 50 0 25 400 25 0 0 0 0 0\nintr 1 2 3\n";
        Assert.Equal((1000UL, 850UL), ProcessParsers.ParseCpuTotals(stat));
        Assert.Equal(2, ProcessParsers.CountCpus(stat));
        Assert.Equal(1, ProcessParsers.CountCpus(""));
    }

    [Fact]
    public void Status_io_passwd_and_meminfo()
    {
        Assert.Equal(1000, ProcessParsers.ParseUid("Name:\tbash\nUmask:\t0022\nUid:\t1000\t1000\t1000\t1000\nGid:\t1000\n"));
        Assert.Null(ProcessParsers.ParseUid("Name:\tbash\n"));
        Assert.Equal((4096L, 8192L), ProcessParsers.ParseIo("rchar: 1\nwchar: 2\nsyscr: 3\nsyscw: 4\nread_bytes: 4096\nwrite_bytes: 8192\ncancelled_write_bytes: 0\n"));
        Assert.Null(ProcessParsers.ParseIo(""));
        var users = ProcessParsers.ParsePasswd("# comment\nroot:x:0:0:root:/root:/bin/bash\nwww-data:x:33:33::/var/www:/usr/sbin/nologin\n");
        Assert.Equal("root", users[0]);
        Assert.Equal("www-data", users[33]);
        Assert.Equal(2048L * 1024, ProcessParsers.ParseMemTotal("MemTotal:        2048 kB\nMemFree: 1 kB\n"));
    }

    [Fact]
    public void Command_lines_are_joined_shortened_and_kernel_threads_bracketed()
    {
        Assert.Equal("/usr/bin/python3 -m http.server 8000", ProcessParsers.ParseCmdline("/usr/bin/python3\0-m\0http.server\08000\0", "python3"));
        Assert.Equal("[kworker/0:1]", ProcessParsers.ParseCmdline("", "kworker/0:1"));
        Assert.Equal("[kthreadd]", ProcessParsers.ParseCmdline(null, "kthreadd"));
        var longOne = ProcessParsers.ParseCmdline(new string('a', 500), "a");
        Assert.Equal(ProcessParsers.MaxCommandLength, longOne.Length);
        Assert.EndsWith("…", longOne);
    }
}

public class ProcessSamplerTests
{
    private static readonly DateTime T0 = new(2026, 12, 1, 10, 0, 0, DateTimeKind.Utc);

    private static ProcEntry P(int pid, ulong ticks, ulong start = 1, long rss = 100, long? read = null, long? write = null, int uid = 0, string? cmd = null) =>
        new(new ProcStat(pid, $"p{pid}", 'S', 1, ticks, 1, start, rss), uid, read, write, cmd ?? $"/bin/p{pid}");

    private static ProcSnapshot Snap(int second, ulong total, ulong idle, params ProcEntry[] ps) => new(T0.AddSeconds(second), total, idle, ps);

    [Fact]
    public void Cpu_is_top_style_average_with_peak_and_io_is_per_second()
    {
        // 4 cores, 400 ticks per second across them: 100 ticks of one process in a second = one full core = 100 %.
        var snaps = new[]
        {
            Snap(0, 0, 0, P(10, 0, read: 0, write: 0), P(20, 1000, rss: 5000), P(30, 0)),
            Snap(1, 400, 300, P(10, 100, read: 1000, write: 0), P(20, 1000, rss: 6000), P(30, 40)),
            Snap(2, 800, 500, P(10, 300, read: 2000, write: 4000), P(20, 1000, rss: 5500)), // 30 exited
        };
        var s = ProcessSampleBuilder.Build(snaps, cpuCount: 4, memoryTotalBytes: 4096L * 10_000, pageSize: 4096, new Dictionary<int, string> { [0] = "root" });

        Assert.Equal(2, s.DurationSeconds);
        Assert.Equal(2, s.ProcessCount);
        Assert.Equal([25.0, 50.0], s.CpuSeries);
        Assert.True(s.IoAvailable);

        var a = s.Processes.Single(p => p.Pid == 10);
        Assert.Equal(150, a.CpuPercent);     // 300 of 800 ticks × 4 cores
        Assert.Equal(200, a.CpuPeakPercent); // the second second
        Assert.Equal(1000, a.ReadBytesPerSec);
        Assert.Equal(2000, a.WriteBytesPerSec);
        Assert.Equal("root", a.User);

        var mem = s.Processes.Single(p => p.Pid == 20);
        Assert.Equal(0, mem.CpuPercent);
        Assert.Equal(5500L * 4096, mem.RssBytes);
        Assert.Equal(6000L * 4096, mem.RssPeakBytes);
        Assert.Equal(55, mem.MemoryPercent);

        var gone = s.Processes.Single(p => p.Pid == 30); // exited mid-recording: kept with what was seen
        Assert.Equal(20, gone.CpuPercent);
        Assert.Equal(s.Processes.OrderByDescending(p => p.CpuPercent).Select(p => p.Pid), s.Processes.Select(p => p.Pid));
    }

    [Fact]
    public void A_reused_pid_is_a_different_process()
    {
        var snaps = new[]
        {
            Snap(0, 0, 0, P(50, 9000, start: 10)),
            Snap(1, 400, 400, P(50, 5, start: 20)),
            Snap(2, 800, 800, P(50, 45, start: 20)),
        };
        var s = ProcessSampleBuilder.Build(snaps, 4, 1, 4096, new Dictionary<int, string>());
        var p = s.Processes.Single(x => x.Pid == 50);
        Assert.Equal(40, p.CpuPeakPercent); // 40 of 400 ticks × 4, never 9000 → 5
        Assert.Equal("0", p.User);          // uid with no passwd entry
    }

    [Fact]
    public void Only_the_busiest_processes_are_kept_and_the_result_fits_the_command_detail()
    {
        var first = Enumerable.Range(1, 400).Select(i => P(i, 0, rss: i, read: 0, write: 0, cmd: new string('x', ProcessParsers.MaxCommandLength))).ToArray();
        var second = Enumerable.Range(1, 400).Select(i => P(i, (ulong)(i % 37), rss: (i * 7919) % 400, read: i * 3 % 11 * 100, write: 0, cmd: new string('x', ProcessParsers.MaxCommandLength))).ToArray();
        var s = ProcessSampleBuilder.Build([Snap(0, 0, 0, first), Snap(1, 400, 0, second)], 4, 1 << 30, 4096, new Dictionary<int, string>());

        Assert.Equal(400, s.ProcessCount);
        Assert.InRange(s.Processes.Count, ProcessSampleBuilder.TopByCpu, ProcessSampleBuilder.TopByCpu + ProcessSampleBuilder.TopByMemory + ProcessSampleBuilder.TopByIo);
        Assert.Equal(s.Processes.Count, s.Processes.Select(p => p.Pid).Distinct().Count());
        Assert.InRange(JsonSerializer.Serialize(s, AgentJsonContext.Default.ProcessSample).Length, 1, 64 * 1024);
    }

    [Fact]
    public async Task Reads_a_proc_tree_and_records()
    {
        var root = Path.Combine(Path.GetTempPath(), "alastor-proc-" + Guid.NewGuid().ToString("N"));
        try
        {
            Directory.CreateDirectory(Path.Combine(root, "proc", "1234"));
            Directory.CreateDirectory(Path.Combine(root, "proc", "self"));
            Directory.CreateDirectory(Path.Combine(root, "proc", "99")); // vanished: no files
            File.WriteAllText(Path.Combine(root, "proc", "stat"), "cpu  100 0 50 800 50 0 0 0\ncpu0 100 0 50 800 50 0 0 0\n");
            File.WriteAllText(Path.Combine(root, "proc", "meminfo"), "MemTotal: 1000 kB\n");
            File.WriteAllText(Path.Combine(root, "proc", "1234", "stat"), "1234 (nginx) S 1 1234 1234 0 -1 0 0 0 0 0 7 3 0 0 20 0 2 0 555 1 10 0");
            File.WriteAllText(Path.Combine(root, "proc", "1234", "status"), "Name:\tnginx\nUid:\t33\t33\t33\t33\n");
            File.WriteAllText(Path.Combine(root, "proc", "1234", "cmdline"), "nginx: worker process\0");
            File.WriteAllText(Path.Combine(root, "passwd"), "www-data:x:33:33::/var/www:/usr/sbin/nologin\n");

            var sampler = new ProcessSampler(Path.Combine(root, "proc"), Path.Combine(root, "passwd"));
            var snap = sampler.ReadSnapshot();
            var e = Assert.Single(snap.Processes);
            Assert.Equal(10UL, e.Stat.CpuTicks);
            Assert.Equal("nginx: worker process", e.Command);
            Assert.Null(e.ReadBytes); // no io file

            var sample = await sampler.SampleAsync(1, CancellationToken.None);
            Assert.Equal(1, sample.CpuCount);
            Assert.Equal(1000L * 1024, sample.MemoryTotalBytes);
            Assert.False(sample.IoAvailable);
            var p = Assert.Single(sample.Processes);
            Assert.Equal("www-data", p.User);
            Assert.Equal("nginx", p.Name);
            Assert.InRange(sample.DurationSeconds, 0.5, 5);
        }
        finally
        {
            try { Directory.Delete(root, true); } catch (IOException) { }
        }
    }
}

[Collection(ServerHostCollection.Name)]
public sealed class ProcessApiTests : IClassFixture<ServerApiTests.Factory>
{
    private readonly ServerApiTests.Factory _factory;
    private static readonly JsonSerializerOptions Json = new(JsonSerializerDefaults.Web) { Converters = { new System.Text.Json.Serialization.JsonStringEnumConverter() } };

    public ProcessApiTests(ServerApiTests.Factory factory) => _factory = factory;

    [Fact]
    public async Task A_recording_is_queued_answered_and_kept_as_the_latest()
    {
        var admin = _factory.CreateClient(new WebApplicationFactoryClientOptions { HandleCookies = true });
        (await admin.PostAsJsonAsync("/api/auth/login", new { username = "admin", password = "test-password-123" })).EnsureSuccessStatusCode();
        admin.DefaultRequestHeaders.Add("X-Alastor-Request", "1");
        var token = await (await admin.PostAsJsonAsync("/api/enrollment-tokens", new { note = "top" })).Content.ReadFromJsonAsync<JsonElement>();
        var enroll = await _factory.CreateClient().PostAsJsonAsync("/api/agent/enroll",
            new EnrollRequest(token.GetProperty("secret").GetString()!, "top-01", "Ubuntu 24.04.1 LTS", "ubuntu", "24.04", "x64", "0.1.0", null));
        var resp = (await enroll.Content.ReadFromJsonAsync<EnrollResponse>(Json))!;
        var agent = _factory.CreateClient();
        agent.DefaultRequestHeaders.Authorization = new AuthenticationHeaderValue("Bearer", resp.AgentSecret);
        var id = resp.AgentId;

        Assert.Equal(HttpStatusCode.NoContent, (await admin.GetAsync($"/api/hosts/{id}/processes/latest")).StatusCode);
        Assert.Equal(HttpStatusCode.BadRequest, (await admin.PostAsJsonAsync($"/api/hosts/{id}/processes/sample", new { seconds = 600 })).StatusCode);
        Assert.Equal(HttpStatusCode.NotFound, (await admin.PostAsJsonAsync($"/api/hosts/{Guid.NewGuid()}/processes/sample", new { seconds = 5 })).StatusCode);

        var queued = await admin.PostAsJsonAsync($"/api/hosts/{id}/processes/sample", new { seconds = 10 });
        Assert.Equal(HttpStatusCode.Accepted, queued.StatusCode);
        var commandId = (await queued.Content.ReadFromJsonAsync<JsonElement>(Json)).GetProperty("id").GetString();
        var cmd = Assert.Single((await agent.GetFromJsonAsync<List<AgentCommand>>("/api/agent/commands", Json))!);
        Assert.Equal(AgentCommandTypes.ProcessSample, cmd.Type);
        Assert.Equal("10", cmd.Payload["seconds"]);

        var pending = await admin.GetFromJsonAsync<JsonElement>($"/api/hosts/{id}/processes/{commandId}", Json);
        Assert.Equal("Delivered", pending.GetProperty("status").GetString());

        var sample = new ProcessSample(DateTime.UtcNow, 10, 2, 1 << 30, 120, [12.5, 40], true,
            [new ProcessInfo(42, 1, "root", "yes", "yes", "R", 1, 99.5, 100, 1 << 20, 1 << 20, 0.1, 0, 0)]);
        await agent.PostAsJsonAsync($"/api/agent/commands/{cmd.Id}/result",
            new AgentCommandResult(true, "Recorded 120 processes for 10 s") { Detail = JsonSerializer.Serialize(sample, AgentJsonContext.Default.ProcessSample) },
            AgentJsonContext.Default.AgentCommandResult);

        var done = await admin.GetFromJsonAsync<JsonElement>($"/api/hosts/{id}/processes/{commandId}", Json);
        Assert.Equal("Succeeded", done.GetProperty("status").GetString());
        Assert.Equal("yes", done.GetProperty("sample").GetProperty("processes")[0].GetProperty("name").GetString());
        var latest = await admin.GetFromJsonAsync<JsonElement>($"/api/hosts/{id}/processes/latest", Json);
        Assert.Equal(commandId, latest.GetProperty("commandId").GetString());
        Assert.Equal(10, latest.GetProperty("seconds").GetInt32());

        // Read-only keys can't record or read command lines.
        var key = await (await admin.PostAsJsonAsync("/api/api-keys", new { name = "top-reader" })).Content.ReadFromJsonAsync<JsonElement>();
        var reader = _factory.CreateClient();
        reader.DefaultRequestHeaders.Add("X-Api-Key", key.GetProperty("secret").GetString());
        Assert.Equal(HttpStatusCode.Forbidden, (await reader.GetAsync($"/api/hosts/{id}/processes/latest")).StatusCode);
        Assert.Equal(HttpStatusCode.Forbidden, (await reader.PostAsJsonAsync($"/api/hosts/{id}/processes/sample", new { seconds = 5 })).StatusCode);

        // An offline host isn't asked: a recording queued for later would be meaningless.
        using (var scope = _factory.Services.CreateScope())
        {
            var db = scope.ServiceProvider.GetRequiredService<AlastorDbContext>();
            var host = await db.Hosts.FindAsync(id);
            host!.IsOnline = false;
            await db.SaveChangesAsync();
        }
        Assert.Equal(HttpStatusCode.Conflict, (await admin.PostAsJsonAsync($"/api/hosts/{id}/processes/sample", new { seconds = 5 })).StatusCode);
    }
}

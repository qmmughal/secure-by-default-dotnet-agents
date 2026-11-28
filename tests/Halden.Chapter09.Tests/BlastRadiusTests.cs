using System.Diagnostics;
using Halden.Core;
using Halden.Identity;
using Halden.Security;
using Halden.TestKit;
using Microsoft.Extensions.AI;
using Microsoft.SemanticKernel;

namespace Halden.Chapter09.Tests;

public sealed class TempTree : IDisposable
{
    public string Root { get; } = Directory.CreateTempSubdirectory("halden-").FullName;

    public string Reports => Directory.CreateDirectory(Path.Combine(Root, "reports")).FullName;

    public void Dispose() => Directory.Delete(Root, recursive: true);
}

public class BlastRadiusTests
{
    // [start:ch09-path-test]
    [Fact]
    public void Paths_inside_the_root_resolve_and_paths_outside_do_not()
    {
        using var t = new TempTree();
        File.WriteAllText(Path.Combine(t.Reports, "q3.txt"), "ok");
        File.WriteAllText(Path.Combine(t.Root, "secret.txt"), "top secret");
        var guard = new PathGuard(t.Reports);

        Assert.EndsWith("q3.txt", guard.Resolve("q3.txt"));
        Assert.EndsWith("q3.txt", guard.Resolve("./sub/../q3.txt"));

        foreach (
            var attack in new[]
            { "../secret.txt", "sub/../../secret.txt",
            Path.Combine(t.Root, "secret.txt"), "/etc/passwd", "",
            "q3.txt\0.png" })
            Assert.Throws<UnauthorizedAccessException>(() =>
                guard.Resolve(attack));
    }

    [Fact]
    public void A_sibling_folder_with_the_same_prefix_is_not_inside_the_root()
    {
        using var t = new TempTree();
        var evil =
            Directory.CreateDirectory(Path.Combine(t.Root, "reports-evil"))
            .FullName;
        File.WriteAllText(Path.Combine(evil, "x.txt"), "x");
        var guard = new PathGuard(t.Reports);

        Assert.Throws<UnauthorizedAccessException>(() =>
            guard.Resolve("../reports-evil/x.txt"));
    }

    [Fact]
    public void A_symbolic_link_cannot_be_used_to_leave_the_root()
    {
        Assert.SkipWhen(OperatingSystem.IsWindows(),
            "Creating symbolic links needs elevated rights on Windows.");
        using var t = new TempTree();
        var outside =
            Directory.CreateDirectory(Path.Combine(t.Root, "private")).FullName;
        File.WriteAllText(Path.Combine(outside, "keys.txt"), "keys");
        File.CreateSymbolicLink(Path.Combine(t.Reports, "shortcut.txt"),
            Path.Combine(outside, "keys.txt"));
        Directory.CreateSymbolicLink(Path.Combine(t.Reports, "docs"), outside);
        File.CreateSymbolicLink(Path.Combine(t.Reports, "relative.txt"),
            "../private/keys.txt");
        var guard = new PathGuard(t.Reports);

        Assert.Throws<UnauthorizedAccessException>(() =>
            guard.Resolve("shortcut.txt"));
        Assert.Throws<UnauthorizedAccessException>(() =>
            guard.Resolve("docs/keys.txt"));
        Assert.Throws<UnauthorizedAccessException>(() =>
            guard.Resolve("relative.txt"));
    }

    [Fact]
    public void A_symbolic_link_that_stays_inside_the_root_is_fine()
    {
        Assert.SkipWhen(OperatingSystem.IsWindows(),
            "Creating symbolic links needs elevated rights on Windows.");
        using var t = new TempTree();
        File.WriteAllText(Path.Combine(t.Reports, "real.txt"), "ok");
        File.CreateSymbolicLink(Path.Combine(t.Reports, "alias.txt"),
            Path.Combine(t.Reports, "real.txt"));

        Assert.EndsWith("real.txt",
            new PathGuard(t.Reports).Resolve("alias.txt"));
    }
    // [end:ch09-path-test]

    // [start:ch09-sk-test]
    [Fact]
    public async Task
        A_semantic_kernel_filter_refuses_model_chosen_paths_outside_the_folder()
    {
        using var t = new TempTree();
        var kernel = new Kernel();
        var plugin = new FileTool();
        kernel.Plugins.AddFromObject(plugin, "files");
        kernel.FunctionInvocationFilters.Add(
            new Halden.SemanticKernelFilters.PathArgumentFilter(
            new PathGuard(t.Reports), "localFilePath"));
        var ct = TestContext.Current.CancellationToken;

        await kernel.InvokeAsync("files", "Write",
            new() { ["localFilePath"] = "report.txt" }, ct);
        await Assert.ThrowsAsync<KernelException>(() =>
            kernel.InvokeAsync("files", "Write",
                new() { ["localFilePath"] = "../../../etc/cron.d/evil" }, ct));

        // the body only ran for the safe call
        Assert.Equal(["report.txt"], plugin.Written);
    }

    private sealed class FileTool
    {
        public List<string> Written { get; } = [];

        [KernelFunction]
        public string Write(string localFilePath)
        {
            Written.Add(localFilePath);
            return "ok";
        }
    }
    // [end:ch09-sk-test]

    // [start:ch09-process-test]
    [Fact]
    public async Task
        Only_allow_listed_programs_run_and_arguments_are_never_shell_parsed()
    {
        Assert.SkipUnless(OperatingSystem.IsLinux(),
            "These process tests use /bin utilities.");
        var runner =
            new BoundedProcess(new HashSet<string> { "/bin/echo" },
            TimeSpan.FromSeconds(5), 10_000);
        var ct = TestContext.Current.CancellationToken;

        var result =
            await runner.RunAsync("/bin/echo",
            ["hello; cat /etc/passwd $(whoami)"], ct);

        // printed literally, not executed
        Assert.Equal("hello; cat /etc/passwd $(whoami)\n", result.Output);
        await Assert.ThrowsAsync<UnauthorizedAccessException>(() =>
            runner.RunAsync("/bin/sh", ["-c", "id"], ct));
    }

    [Fact]
    public async Task A_runaway_process_is_killed_at_the_timeout()
    {
        Assert.SkipUnless(OperatingSystem.IsLinux(),
            "These process tests use /bin utilities.");
        var runner =
            new BoundedProcess(new HashSet<string> { "/bin/sleep" },
            TimeSpan.FromMilliseconds(400), 10_000);
        var watch = Stopwatch.StartNew();

        var result =
            await runner.RunAsync("/bin/sleep", ["30"],
            TestContext.Current.CancellationToken);

        Assert.True(result.TimedOut);
        Assert.True(watch.Elapsed < TimeSpan.FromSeconds(10));
    }

    [Fact]
    public async Task Output_is_capped()
    {
        Assert.SkipUnless(OperatingSystem.IsLinux(),
            "These process tests use /bin utilities.");
        var runner =
            new BoundedProcess(new HashSet<string> { "/usr/bin/yes" },
            TimeSpan.FromSeconds(10), 2_000);

        var result =
            await runner.RunAsync("/usr/bin/yes", ["spam"],
            TestContext.Current.CancellationToken);

        Assert.True(result.OutputTruncated);
        Assert.True(result.Output.Length <= 2_000);
    }

    [Fact]
    public async Task The_child_process_does_not_inherit_our_secrets()
    {
        Assert.SkipUnless(OperatingSystem.IsLinux(),
            "These process tests use /bin utilities.");
        Environment.SetEnvironmentVariable("HALDEN_FAKE_SECRET",
            "hunter2-not-real");
        var runner =
            new BoundedProcess(new HashSet<string> { "/usr/bin/env" },
            TimeSpan.FromSeconds(5), 10_000);

        var result =
            await runner.RunAsync("/usr/bin/env", [],
            TestContext.Current.CancellationToken);

        Assert.DoesNotContain("hunter2-not-real", result.Output);
        Assert.DoesNotContain("HALDEN_FAKE_SECRET", result.Output);
    }
    // [end:ch09-process-test]

    // [start:ch09-budget-test]
    [Fact]
    public async Task A_run_that_spends_too_many_tokens_is_stopped()
    {
        var s = Scenario.Create(
            new SecurityOptions
            { Enabled = Controls.Budgets, MaxTotalTokens = 100 },
            [Scenario.Open("GetShipment", ("shipmentId", "HF-2041"))], [],
                tokensPerCall: 100);

        var ex = await Assert.ThrowsAsync<BudgetExceededException>(
            () => s.Agent.AskAsync(s.Run, "Status?",
                ct: TestContext.Current.CancellationToken));

        Assert.Contains("tokens", ex.Message);
    }

    [Fact]
    public async Task A_run_that_makes_too_many_model_calls_is_stopped()
    {
        var s = Scenario.Create(
            new SecurityOptions
            { Enabled = Controls.Budgets, MaxModelCalls = 1 },
            [Scenario.Open("GetShipment", ("shipmentId", "HF-2041"))], []);

        await Assert.ThrowsAsync<BudgetExceededException>(
            () => s.Agent.AskAsync(s.Run, "Status?",
                ct: TestContext.Current.CancellationToken));
    }

    [Fact]
    public async Task The_kill_switch_stops_new_runs_immediately()
    {
        var kill = new ManualKillSwitch();
        var s = Scenario.Create(
            new SecurityOptions { Enabled = Controls.None }, [], [],
            killSwitch: kill);

        // works
        await s.Agent.AskAsync(s.Run, "Status?",
            ct: TestContext.Current.CancellationToken);
        kill.Engage();
        await Assert.ThrowsAsync<AgentDisabledException>(
            () => s.Agent.AskAsync(Scenario.PriyaRun(), "Status?",
                ct: TestContext.Current.CancellationToken));
        kill.Release();
        await s.Agent.AskAsync(Scenario.PriyaRun(), "Status?",
            ct: TestContext.Current.CancellationToken);
    }
    // [end:ch09-budget-test]

    // [start:ch09-tool-limits-test]
    [Fact]
    public async Task A_slow_tool_times_out_and_a_huge_result_is_capped()
    {
        var slow =
            AIFunctionFactory.Create(async (CancellationToken ct) =>
            { await Task.Delay(TimeSpan.FromSeconds(30), ct); return "late"; },
            "slow", "Slow tool.");
        var big =
            AIFunctionFactory.Create(() => new string('x', 50_000), "big",
            "Big tool.");
        var ct = TestContext.Current.CancellationToken;

        var timedOut =
            await new TimeoutFunction(slow, TimeSpan.FromMilliseconds(200))
            .InvokeAsync(new AIFunctionArguments(), ct);
        var capped =
            await new CappedResultFunction(big, 1_000)
            .InvokeAsync(new AIFunctionArguments(), ct);

        Assert.Contains("timed out", timedOut?.ToString());
        Assert.InRange(capped?.ToString()?.Length ?? 0, 1_000, 1_100);
        Assert.Contains("truncated 49000 characters", capped?.ToString());
    }

    [Fact]
    public async Task
        One_user_cannot_hold_more_than_their_share_of_concurrent_runs()
    {
        var gate = new ConcurrencyGate(maxPerUser: 2);

        using var a = await gate.TryEnterAsync("priya");
        using var b = await gate.TryEnterAsync("priya");
        var third = await gate.TryEnterAsync("priya");
        using var other = await gate.TryEnterAsync("omar");

        Assert.NotNull(a);
        Assert.NotNull(b);
        Assert.Null(third);
        Assert.NotNull(other);
        a!.Dispose();
        using var fourth = await gate.TryEnterAsync("priya");
        Assert.NotNull(fourth);
    }
    // [end:ch09-tool-limits-test]

    // [start:ch09-secrets-test]
    [Fact]
    public void Each_tool_can_read_only_its_own_secrets()
    {
        var vault =
            new ToolSecretVault(new Dictionary<string,
            IReadOnlyDictionary<string, string>>
        {
            ["SendEmail"] = new Dictionary<string,
                string> { ["smtp-password"] = "not-a-real-secret" },
            ["GetShipment"] = new Dictionary<string,
                string> { ["tms-read-key"] = "not-a-real-key" },
        });

        Assert.Equal("not-a-real-key",
            vault.Get("GetShipment", "tms-read-key"));
        Assert.Throws<UnauthorizedAccessException>(() =>
            vault.Get("GetShipment", "smtp-password"));
        Assert.Throws<UnauthorizedAccessException>(() =>
            vault.Get("IssueCredit", "tms-read-key"));
    }

    [Fact]
    public void Credentials_come_from_the_platform_not_from_a_file()
    {
        // Construction makes no network call; this only proves the types
        // and the shape compile and wire up.
        Assert.IsType<Azure.Identity.ManagedIdentityCredential>(
            HaldenCredentials.ForEnvironment(isProduction: true));
        Assert.IsType<Azure.Identity.AzureCliCredential>(
            HaldenCredentials.ForEnvironment(isProduction: false));
    }
    // [end:ch09-secrets-test]
}

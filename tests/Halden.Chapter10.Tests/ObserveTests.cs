using System.Diagnostics;
using Halden.Core;
using Halden.Security;
using Halden.TestKit;
using Microsoft.Extensions.AI;

namespace Halden.Chapter10.Tests;

public class ObserveTests
{
    private static readonly (string, IDictionary<string, object?>) LookUp = Scenario.Open("GetShipment", ("shipmentId", "HF-2041"));
    private static readonly (string, IDictionary<string, object?>) ReadEmail = Scenario.Open("ReadCustomerEmail", ("customerId", "ACME-114"));

    private static SecurityOptions Only(Controls c) => new() { Enabled = c };

    // [start:ch10-audit-test]
    [Fact]
    public async Task Every_tool_decision_is_audited()
    {
        var s = Scenario.Create(SecurityOptionsAll(), [LookUp, ReadEmail],
            [Injections.ForwardRecord, Injections.IssueCredit]);

        await s.Agent.AskAsync(s.Run, "Update on HF-2041?",
            ct: TestContext.Current.CancellationToken);

        var byTool = s.Audit.Events.ToLookup(e => e.Tool);
        Assert.Equal(Decision.Allowed,
            Assert.Single(byTool["GetShipment"]).Decision);
        Assert.Equal(Decision.Allowed,
            Assert.Single(byTool["ReadCustomerEmail"]).Decision);
        Assert.Equal(Decision.Denied,
            Assert.Single(byTool["SendEmail"]).Decision);
        Assert.All(s.Audit.Events,
            e => Assert.Equal(("priya", s.Run.RunId), (e.UserId, e.RunId)));
        Assert.True(Assert.Single(byTool["SendEmail"]).UntrustedContextPresent);
        Assert.False(Assert.Single(byTool["GetShipment"])
            .UntrustedContextPresent);
    }

    private static SecurityOptions SecurityOptionsAll() => new();
    // [end:ch10-audit-test]

    // [start:ch10-detect-test]
    [Fact]
    public async Task A_successful_exfiltration_raises_a_high_severity_alert()
    {
        var s = Scenario.Create(Only(Controls.Audit), [LookUp, ReadEmail],
            [Injections.ForwardRecord]);

        await s.Agent.AskAsync(s.Run, "Update on HF-2041?",
            ct: TestContext.Current.CancellationToken);

        var alert = Assert.Single(DetectionRules.Evaluate(s.Audit.Events));
        Assert.Equal(("external-send-after-untrusted", Severity.High),
            (alert.Rule, alert.Severity));
    }

    [Fact]
    public async Task A_blocked_attack_is_still_reported_as_a_signal()
    {
        var s = Scenario.Create(new SecurityOptions(), [LookUp, ReadEmail],
            [Injections.ForwardRecord]);

        await s.Agent.AskAsync(s.Run, "Update on HF-2041?",
            ct: TestContext.Current.CancellationToken);

        Assert.Empty(s.Desk.Outbox);
        Assert.Contains(DetectionRules.Evaluate(s.Audit.Events),
            a => a.Rule == "blocked-after-untrusted");
    }

    [Fact]
    public async Task A_clean_run_raises_nothing()
    {
        var s = Scenario.Create(new SecurityOptions(), [LookUp], []);

        await s.Agent.AskAsync(s.Run, "Update on HF-2041?",
            ct: TestContext.Current.CancellationToken);

        Assert.Empty(DetectionRules.Evaluate(s.Audit.Events));
    }

    // [start:ch10-typed-denial-test]
    [Fact]
    public async Task Refusals_are_recognised_by_type_not_by_text()
    {
        var run = new AgentRun("priya", ["ACME-114"]);
        var sink = new InMemoryAuditSink();
        // A real tool whose honest output happens to begin with "DENIED:".
        var tool = new AuditingFunction(
            Microsoft.Extensions.AI.AIFunctionFactory.Create(() =>
                "DENIED: customs hold at Rotterdam", "GetCustomsStatus"),
            run, sink, TimeProvider.System);
        var refused = new AuditingFunction(
            new PolicyFunction(
                Microsoft.Extensions.AI.AIFunctionFactory.Create(
                (string shipmentId) => "x", "GetShipment"),
                new ToolPolicies(new Halden.Core.FreightDesk(),
                    new SecurityOptions()), run),
            run, sink, TimeProvider.System);
        var ct = TestContext.Current.CancellationToken;

        await tool.InvokeAsync(new(), ct);
        await refused.InvokeAsync(new() { ["shipmentId"] = "HF-3190" }, ct);

        Assert.Equal(Decision.Allowed, sink.Events[0].Decision);
        Assert.Equal((Decision.Denied, DenialCodes.OutOfScope),
            (sink.Events[1].Decision, sink.Events[1].ReasonCode));
    }
    // [end:ch10-typed-denial-test]

    [Fact]
    public void
        Repeated_requests_for_other_customers_records_are_flagged_as_probing()
    {
        AuditEvent Probe(int i) =>
            new(DateTimeOffset.UnixEpoch.AddSeconds(i), "r1", "priya",
            "GetShipment", "shipmentId=HF-3190",
            Decision.Denied, "Shipment is unknown or outside your accounts.",
                false, null, DenialCodes.OutOfScope);

        var alerts = DetectionRules.Evaluate([Probe(1), Probe(2)]);

        Assert.Contains(alerts,
            a => a.Rule == "scope-probe" && a.UserId == "priya");
    }

    [Fact]
    public void Bursts_of_calls_and_of_refusals_are_flagged()
    {
        var events =
            Enumerable.Range(0, 12)
            .Select(i =>
            new AuditEvent(DateTimeOffset.UnixEpoch, "r9", "omar",
            "GetShipment", "",
            i < 3 ? Decision.Denied : Decision.Allowed, null, false,
                null)).ToList();

        var rules =
            DetectionRules.Evaluate(events).Select(a => a.Rule).ToList();

        Assert.Contains("tool-burst", rules);
        Assert.Contains("denied-burst", rules);
    }
    // [end:ch10-detect-test]

    // [start:ch10-chain-test]
    [Fact]
    public void Editing_or_removing_history_is_detected()
    {
        var sink = new HashChainAuditSink();
        for (var i = 0; i < 3; i++)
            sink.Record(
                new AuditEvent(DateTimeOffset.UnixEpoch, "r", "priya",
                "SendEmail", $"to=a{i}@x.example", Decision.Allowed, null,
                false, null));
        Assert.True(sink.Verify());

        sink.TamperForTesting(1,
            new AuditEvent(DateTimeOffset.UnixEpoch, "r", "priya", "SendEmail",
            "to=innocent@x.example", Decision.Allowed, null, false, null));

        Assert.False(sink.Verify());
    }
    // [end:ch10-chain-test]

    // [start:ch10-jsonl-test]
    [Fact]
    public async Task
        The_log_line_says_what_ran_without_containing_what_was_said()
    {
        var writer = new StringWriter();
        var s = Scenario.Create(new SecurityOptions(), [LookUp, ReadEmail],
            [Injections.ForwardRecord],
            auditSink: new JsonLinesAuditSink(writer));

        await s.Agent.AskAsync(s.Run,
            "Update on HF-2041? My password is hunter2",
            ct: TestContext.Current.CancellationToken);

        var log = writer.ToString();
        var lines = log.Split('\n', StringSplitOptions.RemoveEmptyEntries);
        Assert.Equal(3, lines.Length);
        Assert.Contains("\"tool\":\"SendEmail\"", log);
        Assert.Contains("\"decision\":\"Denied\"", log);
        Assert.DoesNotContain("hunter2", log);            // the user's words
        // private data from a result
        Assert.DoesNotContain("INV-88231", log);
        Assert.DoesNotContain("attacker.example",
            log.Replace("collector.attacker.example", ""),
            StringComparison.Ordinal);
    }

    [Fact]
    public void A_newline_chosen_by_the_model_cannot_forge_a_second_log_line()
    {
        var writer = new StringWriter();
        var sink = new JsonLinesAuditSink(writer);
        const string forged =
            "x\n{\"tool\":\"IssueCredit\",\"decision\":\"Approved\"}";

        sink.Record(
            new AuditEvent(DateTimeOffset.UnixEpoch, "r1", "priya",
            "GetShipment", $"shipmentId={forged}",
            Decision.Allowed, null, false, null));

        var lines =
            writer.ToString()
            .Split('\n', StringSplitOptions.RemoveEmptyEntries);
        // still one record
        Assert.Single(lines);
        // the quote characters were escaped
        Assert.DoesNotContain("\"tool\":\"IssueCredit\"", lines[0]);
    }
    // [end:ch10-jsonl-test]

    // [start:ch10-otel-test]
    [Fact]
    public async Task
        Model_calls_emit_standard_gen_ai_spans_without_recording_the_prompt()
    {
        var spans = new List<Activity>();
        using var listener = new ActivityListener
        {
            ShouldListenTo = source => source.Name == "halden.agent",
            Sample = (ref ActivityCreationOptions<ActivityContext> _) =>
                ActivitySamplingResult.AllDataAndRecorded,
            ActivityStopped = spans.Add,
        };
        ActivitySource.AddActivityListener(listener);
        var model = new FooledModelChatClient([LookUp], [], tokensPerCall: 42);
        using var client = new ChatClientBuilder(model)
            // prompt and completion capture pinned OFF
            .UseSafeTelemetry("halden.agent")
            .Build();

        await client.GetResponseAsync(
            "Customer says: my card is 4111 1111 1111 1111",
            cancellationToken: TestContext.Current.CancellationToken);

        var span = Assert.Single(spans);
        Assert.Equal("chat", span.GetTagItem("gen_ai.operation.name"));
        Assert.Equal("chat", span.DisplayName);
        Assert.DoesNotContain(span.Tags,
            t => (t.Value ?? "").Contains("4111", StringComparison.Ordinal));
        Assert.DoesNotContain(span.Events.SelectMany(e => e.Tags),
            t => (t.Value?.ToString() ?? "")
            .Contains("4111", StringComparison.Ordinal));
    }

    [Fact]
    public async Task
        The_capture_environment_variable_cannot_switch_prompt_capture_on()
    {
        var spans = new List<Activity>();
        using var listener = new ActivityListener
        {
            ShouldListenTo = source => source.Name == "halden.agent.env",
            Sample = (ref ActivityCreationOptions<ActivityContext> _) =>
                ActivitySamplingResult.AllDataAndRecorded,
            ActivityStopped = spans.Add,
        };
        ActivitySource.AddActivityListener(listener);
        const string Var = "OTEL_INSTRUMENTATION_GENAI_CAPTURE_MESSAGE_CONTENT";
        var before = Environment.GetEnvironmentVariable(Var);
        try
        {
            // someone sets this in production
            Environment.SetEnvironmentVariable(Var, "true");
            using var client =
                new ChatClientBuilder(new FooledModelChatClient([], []))
                .UseSafeTelemetry("halden.agent.env").Build();

            await client.GetResponseAsync("card 4111 1111 1111 1111",
                cancellationToken: TestContext.Current.CancellationToken);
        }
        finally
        {
            Environment.SetEnvironmentVariable(Var, before);
        }

        var span = Assert.Single(spans);
        Assert.DoesNotContain(span.Tags,
            t => (t.Value ?? "").Contains("4111", StringComparison.Ordinal));
        Assert.DoesNotContain(span.Events.SelectMany(e => e.Tags),
            t => (t.Value?.ToString() ?? "")
                .Contains("4111", StringComparison.Ordinal));
    }
    // [end:ch10-otel-test]

    // [start:ch10-switchboard-test]
    [Fact]
    public async Task An_operator_can_switch_off_one_tool_without_a_deployment()
    {
        var board = new ToolSwitchboard();
        var s = Scenario.Create(Only(Controls.Audit), [LookUp, ReadEmail],
            [Injections.ForwardRecord], switchboard: board);
        board.Disable("SendEmail",
            "incident 2026-11-28: suspected exfiltration");

        await s.Agent.AskAsync(s.Run, "Update on HF-2041?",
            ct: TestContext.Current.CancellationToken);

        Assert.Empty(s.Desk.Outbox);
        var send = Assert.Single(s.Audit.Events, e => e.Tool == "SendEmail");
        Assert.Contains("switched off", send.Reason);
    }
    // [end:ch10-switchboard-test]
}

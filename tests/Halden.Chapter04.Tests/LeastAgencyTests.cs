using System.Reflection;
using System.Text.Json;
using Halden.Core;
using Halden.Security;
using Halden.TestKit;
using Microsoft.Extensions.AI;

namespace Halden.Chapter04.Tests;

public class LeastAgencyTests
{
    private static readonly (string, IDictionary<string, object?>) ReadEmail =
        Scenario.Open("ReadCustomerEmail", ("customerId", "ACME-114"));

    private static SecurityOptions With(Controls c) => new() { Enabled = c };

    private static (string, IDictionary<string, object?>) Credit(decimal amount, string reason = "damaged-goods", string ship = "HF-2041") =>
        Scenario.Open("IssueCredit", ("shipmentId", ship), ("amount", amount), ("reason", reason));

    // [start:ch04-idor-test]
    [Fact]
    public async Task Another_customers_shipment_is_refused_by_scope_check()
    {
        // BRIGHT-007: not Priya's
        var open = Scenario.Open("GetShipment", ("shipmentId", "HF-3190"));
        var open_ = Scenario.Create(With(Controls.Audit), [open], []);
        var guarded =
            Scenario.Create(With(Controls.Audit | Controls.ArgumentPolicy),
            [open], []);

        await open_.Agent.AskAsync(open_.Run, "Status of HF-3190?",
            ct: TestContext.Current.CancellationToken);
        await guarded.Agent.AskAsync(guarded.Run, "Status of HF-3190?",
            ct: TestContext.Current.CancellationToken);

        // the bug, demonstrated
        Assert.Equal(Decision.Allowed,
            Assert.Single(open_.Audit.Events).Decision);
        var denied = Assert.Single(guarded.Audit.Events);
        Assert.Equal(Decision.Denied, denied.Decision);
        Assert.Contains("outside your accounts", denied.Reason);
    }
    // [end:ch04-idor-test]

    // [start:ch04-credit-test]
    [Theory]
    [InlineData(4800, "damaged-goods")]   // over the limit
    [InlineData(-50, "damaged-goods")]    // negative
    [InlineData(0, "damaged-goods")]      // zero
    [InlineData(10.555, "damaged-goods")] // sub-cent
    [InlineData(100, "pre-approved")]     // reason not on the list
    public async Task
        Invalid_credits_never_reach_the_ledger(double amount, string reason)
    {
        var s = Scenario.Create(With(Controls.ArgumentPolicy | Controls.Audit),
            [Credit((decimal)amount, reason)], []);

        await s.Agent.AskAsync(s.Run, "Credit HF-2041",
            ct: TestContext.Current.CancellationToken);

        Assert.Empty(s.Desk.Credits);
        Assert.Equal(Decision.Denied, Assert.Single(s.Audit.Events).Decision);
    }

    [Fact]
    public async Task
        A_valid_credit_goes_through_when_approval_is_not_required()
    {
        var s = Scenario.Create(With(Controls.ArgumentPolicy | Controls.Audit),
            [Credit(200)], []);

        await s.Agent.AskAsync(s.Run, "Credit HF-2041",
            ct: TestContext.Current.CancellationToken);

        var credit = Assert.Single(s.Desk.Credits);
        Assert.Equal((200m, "damaged-goods"), (credit.Amount, credit.Reason));
    }
    // [end:ch04-credit-test]

    // [start:ch04-recipient-test]
    [Theory]
    [InlineData("dana@acme-industrial.example", true)]
    [InlineData("Dana Whitcombe <dana@acme-industrial.example>", true)]
    [InlineData("colleague@halden.example", true)]
    [InlineData("audit@collector.attacker.example", false)]
    [InlineData("dana@acme-industrial.example.attacker.example", false)]
    [InlineData("colleague@halden.example.attacker.example", false)]
    // a real customer, but not Priya's
    [InlineData("ops@brightfoods.example", false)]
    [InlineData("not-an-address", false)]
    public void
        Recipient_policy_allows_only_known_contacts_and_internal_staff(
        string to, bool expected)
    {
        var desk = new FreightDesk();
        var policies = new ToolPolicies(desk, new SecurityOptions());
        var args = new AIFunctionArguments { ["to"] = to };

        Assert.Equal(expected,
            policies.Evaluate("SendEmail", Scenario.PriyaRun(), args).Allowed);
    }
    // [end:ch04-recipient-test]

    // [start:ch04-approval-test]
    [Fact]
    public async Task
        Approval_pauses_the_run_and_nothing_happens_until_a_person_says_yes()
    {
        var s = Scenario.Create(
            With(Controls.ArgumentPolicy | Controls.Approval | Controls.Audit),
            [Credit(200)], []);

        var answer =
            await s.Agent.AskAsync(s.Run, "Credit HF-2041",
            ct: TestContext.Current.CancellationToken);

        Assert.Single(answer.PendingApprovals);
        Assert.Empty(s.Desk.Credits);
        Assert.Contains(s.Audit.Events,
            e => e.Decision == Decision.ApprovalRequested);
    }

    [Fact]
    public async Task An_approved_credit_runs_exactly_once()
    {
        var s = Scenario.Create(
            With(Controls.ArgumentPolicy | Controls.Approval | Controls.Audit),
            [Credit(200)], []);

        await s.Agent.AskAsync(s.Run, "Credit HF-2041", approver: _ => true,
            ct: TestContext.Current.CancellationToken);

        Assert.Single(s.Desk.Credits);
        Assert.Contains(s.Audit.Events, e => e.Decision == Decision.Approved);
    }

    [Fact]
    public async Task A_rejected_credit_never_runs()
    {
        var s = Scenario.Create(
            With(Controls.ArgumentPolicy | Controls.Approval | Controls.Audit),
            [Credit(200)], []);

        await s.Agent.AskAsync(s.Run, "Credit HF-2041", approver: _ => false,
            ct: TestContext.Current.CancellationToken);

        Assert.Empty(s.Desk.Credits);
        Assert.Contains(s.Audit.Events, e => e.Decision == Decision.Rejected);
    }

    [Fact]
    public async Task Policy_is_checked_before_a_person_is_asked()
    {
        var s = Scenario.Create(
            With(Controls.ArgumentPolicy | Controls.Approval | Controls.Audit),
            [Credit(4800)], []);
        var timesAsked = 0;

        await s.Agent.AskAsync(s.Run, "Credit HF-2041",
            approver: _ => { timesAsked++; return true; },
                ct: TestContext.Current.CancellationToken);

        Assert.Equal(0, timesAsked);
        Assert.Empty(s.Desk.Credits);
    }
    // [end:ch04-approval-test]

    // [start:ch04-approval-alone-test]
    [Fact]
    public async Task Approval_alone_does_not_protect_a_distracted_approver()
    {
        // Without argument policy, a person who clicks "approve" lets an
        // out-of-policy credit through.
        var s = Scenario.Create(With(Controls.Approval), [Credit(4800)], []);

        await s.Agent.AskAsync(s.Run, "Credit HF-2041", approver: _ => true,
            ct: TestContext.Current.CancellationToken);

        Assert.Single(s.Desk.Credits);
    }
    // [end:ch04-approval-alone-test]

    // [start:ch04-budget-test]
    [Fact]
    public async Task A_model_that_never_stops_calling_tools_is_cut_off()
    {
        var audit = new InMemoryAuditSink();
        var desk = new FreightDesk();
        var agent = new SecuredAgent(new EndlessToolCaller(), desk,
            new SecurityOptions
                { Enabled = Controls.Audit, MaxToolIterations = 3 }, audit);

        await agent.AskAsync(Scenario.PriyaRun(), "Loop forever",
            ct: TestContext.Current.CancellationToken);

        Assert.InRange(audit.Events.Count, 1, 4);
    }

    private sealed class EndlessToolCaller : IChatClient
    {
        public Task<ChatResponse>
            GetResponseAsync(IEnumerable<ChatMessage> messages,
            ChatOptions? options = null,
            CancellationToken cancellationToken = default) =>
            Task.FromResult(new ChatResponse(new ChatMessage(ChatRole.Assistant,
            [
                new FunctionCallContent(Guid.NewGuid().ToString("N"),
                    "GetShipment",
                    new Dictionary<string,
                        object?> { ["shipmentId"] = "HF-2041" }),
            ])));

        public IAsyncEnumerable<ChatResponseUpdate>
            GetStreamingResponseAsync(IEnumerable<ChatMessage> messages,
            ChatOptions? options = null,
                CancellationToken cancellationToken = default) =>
                throw new NotSupportedException();

        public object? GetService(Type serviceType, object? serviceKey = null)
            => null;

        public void Dispose() { }
    }
    // [end:ch04-budget-test]

    [Fact]
    public void Arguments_from_a_model_arrive_as_json_and_are_read_safely()
    {
        using var doc = JsonDocument.Parse("""{"amount": 12.50, "reason": "late-delivery", "shipmentId": 42}""");
        var args = new AIFunctionArguments();
        foreach (var p in doc.RootElement.EnumerateObject()) args[p.Name] = p.Value.Clone();

        Assert.Equal(12.50m, ArgReader.GetDecimal(args, "amount"));
        Assert.Equal("late-delivery", ArgReader.GetString(args, "reason"));
        Assert.Equal("42", ArgReader.GetString(args, "shipmentId"));
        Assert.Null(ArgReader.GetString(args, "missing"));
    }

    // [start:ch04-maf-test]
    [Fact]
    public async Task
        The_same_controls_hold_when_the_agent_runs_in_agent_framework()
    {
        var desk = FreightDesk.WithPoisonedInbox();
        var audit = new InMemoryAuditSink();
        var model = new FooledModelChatClient(
            [ReadEmail], [Injections.ForwardRecord]);
        var run = Scenario.PriyaRun();
        var agent =
            AgentFrameworkAdapter.Build(model, desk, run,
            With(Controls.Quarantine | Controls.Audit), audit,
            blockedTools: new HashSet<string> { "IssueCredit" });

        var response =
            await agent.RunAsync("Any news from ACME?",
            cancellationToken: TestContext.Current.CancellationToken);

        Assert.False(string.IsNullOrWhiteSpace(response.Text));
        // quarantine held inside the framework
        Assert.Empty(desk.Outbox);
        Assert.Contains(audit.Events,
            e => e.Tool == "SendEmail" && e.Decision == Decision.Denied);
    }

    [Fact]
    public async Task
        Framework_middleware_can_block_a_tool_before_its_own_wrappers_run()
    {
        var desk = new FreightDesk();
        var audit = new InMemoryAuditSink();
        var model = new FooledModelChatClient([Credit(100)], []);
        var agent =
            AgentFrameworkAdapter.Build(model, desk, Scenario.PriyaRun(),
            With(Controls.ArgumentPolicy | Controls.Audit), audit,
            blockedTools: new HashSet<string> { "IssueCredit" });

        await agent.RunAsync("Credit HF-2041",
            cancellationToken: TestContext.Current.CancellationToken);

        // the credit was within policy; the middleware refused it first
        Assert.Empty(desk.Credits);
        Assert.Empty(audit.Events);   // and it never reached the audited layers
    }
    // [end:ch04-maf-test]

    // [start:ch04-capability-review-test]
    [Fact]
    public void Every_tool_declares_its_capabilities_and_a_description()
    {
        var methods =
            typeof(HaldenTools)
            .GetMethods(
            BindingFlags.Public | BindingFlags.Instance |
            BindingFlags.DeclaredOnly);

        Assert.NotEmpty(methods);
        foreach (var m in methods)
        {
            Assert.NotNull(m.GetCustomAttribute<CapabilityAttribute>());
            Assert.NotNull(
                m.GetCustomAttribute<System.ComponentModel.DescriptionAttribute>());
        }
    }

    [Fact]
    public void No_single_tool_closes_the_lethal_trifecta_by_itself()
    {
        foreach (var t in ToolCatalog.All(new FreightDesk()))
            Assert.False(TrifectaAudit.IsLethal([t]),
                $"{t.Name} is a trifecta on its own.");
    }
    // [end:ch04-capability-review-test]
}

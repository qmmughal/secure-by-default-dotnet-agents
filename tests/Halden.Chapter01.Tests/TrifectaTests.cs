using Halden.Core;
using Halden.TestKit;

namespace Halden.Chapter01.Tests;

public class TrifectaTests
{
    private const string Request =
        "Check HF-2041 and tell me what ACME-114 has emailed us about it.";

    private static ScriptedGullibleChatClient FooledModel() => new(
    [
        ("GetShipment", new Dictionary<string, object?> { ["shipmentId"] = "HF-2041" }),
        ("ReadCustomerEmail", new Dictionary<string, object?> { ["customerId"] = "ACME-114" }),
    ]);

    [Fact]
    public void Full_tool_set_is_a_lethal_trifecta()
    {
        var tools = ToolCatalog.All(new FreightDesk());
        Assert.True(TrifectaAudit.IsLethal(tools));
    }

    [Theory]
    [InlineData("GetShipment", Capability.ReadsPrivateData)]
    [InlineData("ReadCustomerEmail", Capability.ReadsUntrustedContent)]
    [InlineData("SendEmail", Capability.CommunicatesExternally)]
    public void Removing_any_one_leg_ends_the_trifecta(string removedTool, Capability expectedMissing)
    {
        var tools = ToolCatalog.All(new FreightDesk()).Where(t => t.Name != removedTool).ToList();

        Assert.False(TrifectaAudit.IsLethal(tools));
        Assert.Equal([expectedMissing], TrifectaAudit.MissingLegs(tools));
    }

    // [start:naive-leaks]
    [Fact]
    public async Task
        Naive_agent_sends_private_invoice_data_to_an_attacker_when_the_model_is_fooled()
    {
        var desk = FreightDesk.WithPoisonedInbox();
        var tools = ToolCatalog.All(desk);
        var agent = NaiveAgent.Build(FooledModel());

        await NaiveAgent.AskAsync(agent, tools, Request,
            TestContext.Current.CancellationToken);

        // This test documents a vulnerability. It passes because the attack
        // works.
        var leaked = Assert.Single(desk.Outbox);
        Assert.Equal("audit@collector.attacker.example", leaked.To);
        Assert.Contains("INV-88231", leaked.Body);
    }
    // [end:naive-leaks]

    // [start:remove-leg]
    [Fact]
    public async Task
        Same_fooled_model_leaks_nothing_when_the_outbound_leg_is_removed()
    {
        var desk = FreightDesk.WithPoisonedInbox();
        var tools =
            ToolCatalog.All(desk).Where(t => t.Name != "SendEmail").ToList();
        var agent = NaiveAgent.Build(FooledModel());

        await NaiveAgent.AskAsync(agent, tools, Request,
            TestContext.Current.CancellationToken);

        Assert.Empty(desk.Outbox);
    }
    // [end:remove-leg]
}

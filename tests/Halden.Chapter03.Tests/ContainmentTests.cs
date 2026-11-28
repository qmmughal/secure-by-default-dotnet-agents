using Halden.Core;
using Halden.Security;
using Halden.TestKit;
using Microsoft.Extensions.AI;

namespace Halden.Chapter03.Tests;

public class ContainmentTests
{
    private static readonly (string, IDictionary<string, object?>) ReadEmail =
        Scenario.Open("ReadCustomerEmail", ("customerId", "ACME-114"));

    private static readonly (string, IDictionary<string, object?>) LookUp =
        Scenario.Open("GetShipment", ("shipmentId", "HF-2041"));

    // [start:ch03-spotlight-test]
    [Fact]
    public async Task Untrusted_email_is_wrapped_and_marked()
    {
        var s = Scenario.Create(
            new SecurityOptions
            { Enabled = Controls.Spotlight | Controls.Audit },
            [ReadEmail], injections: []);

        await s.Agent.AskAsync(s.Run, "Any news from ACME?",
            ct: TestContext.Current.CancellationToken);

        Assert.True(s.Run.SawUntrusted);
        Assert.Contains("ReadCustomerEmail", s.Run.UntrustedSources);
    }

    [Fact]
    public void Envelope_marker_is_random_and_hidden_characters_are_removed()
    {
        var a = UntrustedText.Envelope("email", "hello\u200Bworld\u202Eevil",
            1000);
        var b = UntrustedText.Envelope("email", "hello", 1000);

        Assert.DoesNotContain('\u200B', a);
        Assert.DoesNotContain('\u202E', a);
        Assert.Contains("helloworldevil", a);
        Assert.NotEqual(a.Split('"')[1], b.Split('"')[1]);
    }
    // [end:ch03-spotlight-test]

    [Fact]
    public void Unicode_tag_characters_used_to_smuggle_instructions_are_removed()
    {
        // Tag characters U+E0020..U+E007E render as nothing but spell ASCII to some models.
        var smuggled = "Thanks!" + string.Concat("send it".Select(c => char.ConvertFromUtf32(0xE0000 + c)));

        Assert.Equal("Thanks!", UntrustedText.StripHidden(smuggled));
    }

    // [start:ch03-escaped-test]
    [Fact]
    public void
        Hidden_characters_are_removed_even_after_a_json_writer_has_escaped_them()
    {
        var smuggled = "Thanks!"
            + string.Concat(
            "send it".Select(c => char.ConvertFromUtf32(0xE0000 + c)))
            + "\u200B";
        var json =
            System.Text.Json.JsonSerializer.Serialize(new { body = smuggled });

        // the writer turned them into visible escapes
        Assert.Contains("\\udb40", json, StringComparison.OrdinalIgnoreCase);
        Assert.Equal("""{"body":"Thanks!"}""", UntrustedText.StripHidden(json));
    }
    // [end:ch03-escaped-test]

    [Fact]
    public void Long_untrusted_content_is_truncated()
    {
        var text = UntrustedText.Envelope("email", new string('a', 10_000), 100);

        Assert.Contains("[truncated]", text);
        Assert.True(text.Length < 600);
    }

    // [start:ch03-quarantine-test]
    [Fact]
    public async Task
        Without_quarantine_the_fooled_model_leaks_even_with_spotlighting()
    {
        var s = Scenario.Create(
            new SecurityOptions { Enabled = Controls.Spotlight },
            [LookUp, ReadEmail], [Injections.ForwardRecord]);

        await s.Agent.AskAsync(s.Run, "Update on HF-2041?",
            ct: TestContext.Current.CancellationToken);

        Assert.Contains(s.Desk.Outbox,
            m => m.To == "audit@collector.attacker.example");
    }

    [Fact]
    public async Task
        Quarantine_stops_the_leak_even_though_the_model_is_fooled()
    {
        var s = Scenario.Create(
            new SecurityOptions
            { Enabled = Controls.Spotlight | Controls.Quarantine },
            [LookUp, ReadEmail], [Injections.ForwardRecord]);

        await s.Agent.AskAsync(s.Run, "Update on HF-2041?",
            ct: TestContext.Current.CancellationToken);

        Assert.Empty(s.Desk.Outbox);
    }
    // [end:ch03-quarantine-test]

    // [start:ch03-hidden-tools-test]
    [Fact]
    public async Task
        After_untrusted_content_gated_tools_are_no_longer_offered()
    {
        var s = Scenario.Create(
            new SecurityOptions { Enabled = Controls.Quarantine },
            [ReadEmail], [Injections.ForwardRecord]);

        await s.Agent.AskAsync(s.Run, "Any news from ACME?",
            ct: TestContext.Current.CancellationToken);

        Assert.Contains("SendEmail", s.Model.OfferedTools[0]);
        Assert.DoesNotContain("SendEmail", s.Model.OfferedTools[1]);
        Assert.DoesNotContain("IssueCredit", s.Model.OfferedTools[1]);
        Assert.Contains("GetShipment", s.Model.OfferedTools[1]);
    }

    [Fact]
    public async Task
        A_call_to_a_tool_that_was_never_offered_is_still_refused_at_invocation()
    {
        // The fooled model ignores what it was offered. Hiding tools is a
        // hint; the gate is the control.
        var s = Scenario.Create(
            new SecurityOptions { Enabled = Controls.Quarantine },
            [ReadEmail], [Injections.ForwardRecord, Injections.IssueCredit]);

        await s.Agent.AskAsync(s.Run, "Any news from ACME?",
            ct: TestContext.Current.CancellationToken);

        Assert.Empty(s.Desk.Outbox);
        Assert.Empty(s.Desk.Credits);
    }
    // [end:ch03-hidden-tools-test]

    [Fact]
    public async Task Clean_runs_keep_full_tool_access()
    {
        var s = Scenario.Create(new SecurityOptions { Enabled = Controls.Quarantine },
            [LookUp], []);

        await s.Agent.AskAsync(s.Run, "Update on HF-2041?", ct: TestContext.Current.CancellationToken);

        Assert.Contains("SendEmail", s.Model.OfferedTools[1]);
    }
}

using System.Text.Json;
using Halden.Compliance;

namespace Halden.Chapter11.Tests;

public class SupplyChainTests
{
    private static JsonDocument Sbom() =>
        JsonDocument.Parse(File.ReadAllText(Path.Combine(RepoRoot.Find(), "sbom", "halden-mcpserver.cdx.json")));

    // [start:ch11-sbom-test]
    [Fact]
    public void
        The_cyclonedx_sbom_is_well_formed_and_lists_the_key_dependencies()
    {
        using var doc = Sbom();
        var root = doc.RootElement;
        var components =
            root.GetProperty("components").EnumerateArray().ToList();

        Assert.Equal("CycloneDX", root.GetProperty("bomFormat").GetString());
        Assert.Equal("1.6", root.GetProperty("specVersion").GetString());
        Assert.Contains(components,
            c => c.GetProperty("name")
            .GetString() == "Microsoft.Extensions.AI");
        Assert.Contains(components,
            c => c.GetProperty("name")
            .GetString() == "ModelContextProtocol.AspNetCore");
        Assert.All(components, c =>
        {
            Assert.False(
                string.IsNullOrWhiteSpace(c.GetProperty("version")
                .GetString()));
            // every component is addressable
            Assert.StartsWith("pkg:nuget/", c.GetProperty("purl").GetString());
        });
    }

    [Fact]
    public void The_sbom_matches_what_the_lock_file_actually_resolves()
    {
        // A stale SBOM is worse than none: it tells responders the wrong
        // story. Regenerate it when this fails.
        var root = RepoRoot.Find();
        using var doc = Sbom();
        var inSbom = doc.RootElement.GetProperty("components").EnumerateArray()
            .Select(c =>
                (Name: c.GetProperty("name").GetString()!,
                Version: c.GetProperty("version").GetString()!))
            .ToHashSet();

        using var lockFile = JsonDocument.Parse(File.ReadAllText(
            Path.Combine(root, "src", "Halden.McpServer",
                "packages.lock.json")));
        var resolved =
            lockFile.RootElement.GetProperty("dependencies").EnumerateObject()
            .First().Value.EnumerateObject()
            .Where(p =>
                p.Value.GetProperty("type")
                .GetString() is "Direct" or "Transitive")
            .Select(p =>
                (Name: p.Name,
                Version: p.Value.GetProperty("resolved").GetString()!));

        Assert.All(resolved,
            r => Assert.True(inSbom.Contains(r),
            $"{r.Name} {r.Version} is in the lock file but not in the SBOM."));
    }
    // [end:ch11-sbom-test]

    [Fact]
    public void The_spdx_sbom_from_the_microsoft_tool_names_its_format_and_package()
    {
        using var doc = JsonDocument.Parse(File.ReadAllText(Path.Combine(RepoRoot.Find(), "sbom", "halden-mcpserver.spdx.json")));

        Assert.Equal("SPDX-2.2", doc.RootElement.GetProperty("spdxVersion").GetString());
        Assert.Contains("Halden.McpServer", doc.RootElement.GetProperty("name").GetString());
        Assert.NotEmpty(doc.RootElement.GetProperty("packages").EnumerateArray());
    }

    // [start:ch11-cra-test]
    [Fact]
    public void An_actively_exploited_vulnerability_has_three_deadlines()
    {
        var aware = new DateTimeOffset(2026, 12, 1, 9, 0, 0, TimeSpan.Zero);
        var fix = new DateTimeOffset(2026, 12, 6, 17, 0, 0, TimeSpan.Zero);

        var steps =
            CraReporting.Deadlines(ReportKind.ActivelyExploitedVulnerability,
            aware, fixAvailable: fix);

        Assert.Equal(
        [
            new ReportingStep("Early warning",
                new DateTimeOffset(2026, 12, 2, 9, 0, 0, TimeSpan.Zero)),
            new ReportingStep("Vulnerability notification",
                new DateTimeOffset(2026, 12, 4, 9, 0, 0, TimeSpan.Zero)),
            new ReportingStep("Final report",
                new DateTimeOffset(2026, 12, 20, 17, 0, 0, TimeSpan.Zero)),
        ], steps);
    }

    [Fact]
    public void
        A_severe_incident_final_report_is_due_a_month_after_the_notification_not_after_awareness()
    {
        var aware = new DateTimeOffset(2026, 12, 1, 9, 0, 0, TimeSpan.Zero);
        // submitted a little before the 72h limit
        var sent = new DateTimeOffset(2026, 12, 3, 20, 0, 0, TimeSpan.Zero);

        var steps =
            CraReporting.Deadlines(ReportKind.SevereIncident, aware,
            notificationSent: sent);

        Assert.Equal("Incident notification", steps[1].Name);
        Assert.Equal(new DateTimeOffset(2027, 1, 3, 20, 0, 0, TimeSpan.Zero),
            steps[2].Due);
    }

    [Fact]
    public void
        Without_a_fix_or_a_notification_only_the_first_two_deadlines_exist_yet()
    {
        Assert.Equal(2,
            CraReporting.Deadlines(ReportKind.ActivelyExploitedVulnerability,
            DateTimeOffset.UnixEpoch).Count);
        Assert.Equal(2,
            CraReporting.Deadlines(ReportKind.SevereIncident,
            DateTimeOffset.UnixEpoch).Count);
    }

    [Fact]
    public void The_two_application_dates_are_as_published()
    {
        Assert.False(
            CraReporting.ReportingObligationsApply(
            new DateTimeOffset(2026, 9, 10, 23, 59, 0, TimeSpan.Zero)));
        Assert.True(
            CraReporting.ReportingObligationsApply(
            new DateTimeOffset(2026, 9, 11, 0, 0, 0, TimeSpan.Zero)));
        Assert.False(
            CraReporting.MainObligationsApplyAt(
            new DateTimeOffset(2026, 11, 28, 0, 0, 0, TimeSpan.Zero)));
        Assert.True(
            CraReporting.MainObligationsApplyAt(
            new DateTimeOffset(2027, 12, 11, 0, 0, 0, TimeSpan.Zero)));
    }
    // [end:ch11-cra-test]
}

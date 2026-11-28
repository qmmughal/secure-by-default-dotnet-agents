using System.Reflection;
using System.Text.RegularExpressions;
using Halden.Core;

namespace Halden.Chapter02.Tests;

public partial class ThreatModelTests
{
    private static readonly string[] ValidIds =
    [
        .. Enumerable.Range(1, 10).Select(i => $"LLM{i:00}"),
        .. Enumerable.Range(1, 10).Select(i => $"ASI{i:00}"),
        .. Enumerable.Range(1, 10).Select(i => $"MCP{i:00}"),
    ];

    private static string Doc() => File.ReadAllText(Path.Combine(RepoRoot.Find(), "docs", "threat-model.md"));

    // [start:ch02-drift-test]
    [Fact]
    public void
        Every_tool_in_code_is_in_the_threat_model_with_the_same_capabilities()
    {
        var doc = Doc();

        foreach (var tool in ToolCatalog.All(new FreightDesk()))
        {
            var row =
                Regex.Match(doc,
                $@"(?m)^\| {tool.Name} \| (?<caps>[^|]+) \|\s*$");
            Assert.True(row.Success,
                $"{tool.Name} is not in docs/threat-model.md. Add it to the " +
                $"tools table.");

            var documented =
                row.Groups["caps"].Value.Split(',',
                StringSplitOptions.TrimEntries)
                .Select(Enum.Parse<Capability>)
                    .Aggregate(Capability.None, (a, c) => a | c);
            Assert.Equal(tool.Capabilities, documented);
        }
    }

    [Fact]
    public void The_threat_model_lists_no_tool_that_does_not_exist()
    {
        var real =
            ToolCatalog.All(new FreightDesk()).Select(t => t.Name).ToHashSet();
        var toolsSection =
            Doc().Split("## Tools and their capabilities")[1].Split(
            "## Threats")[0];
        var documented =
            Regex.Matches(toolsSection, @"(?m)^\| (?<name>[A-Z]\w+) \|")
            .Select(m => m.Groups["name"].Value)
            .Where(n => n != "Tool");

        Assert.All(documented, n => Assert.Contains(n, real));
    }
    // [end:ch02-drift-test]

    // [start:ch02-controls-test]
    [Fact]
    public void Every_threat_names_a_control_and_a_test_that_exists()
    {
        var root = RepoRoot.Find();
        var testSource =
            string.Join("\n",
            Directory.EnumerateFiles(Path.Combine(root, "tests"), "*.cs",
            SearchOption.AllDirectories)
            .Where(p =>
                !p.Contains(
                $"{Path.DirectorySeparatorChar}obj{Path.DirectorySeparatorChar}"))
            .Select(File.ReadAllText));
        var rows = ThreatRow().Matches(Doc()).ToList();

        Assert.True(rows.Count >= 10, "Expected at least ten threats.");
        foreach (var row in rows)
        {
            var id = row.Groups["id"].Value;
            Assert.False(
                string.IsNullOrWhiteSpace(row.Groups["control"].Value),
                $"{id} has no control.");

            var testName = row.Groups["test"].Value;
            // the named test exists
            Assert.Matches($@"public (async Task|void|Task)\s+{testName}\(",
                testSource);

            foreach (
                var owasp in
                row.Groups["owasp"].Value.Split(',',
                StringSplitOptions.TrimEntries))
                Assert.Contains(owasp, ValidIds);
        }
    }

    [Fact]
    public void Threat_ids_are_unique_and_the_review_date_is_a_real_past_date()
    {
        var doc = Doc();
        var ids =
            ThreatRow().Matches(doc).Select(m => m.Groups["id"].Value).ToList();
        var reviewed =
            Regex.Match(doc, @"Last reviewed: (?<d>\d{4}-\d{2}-\d{2})")
            .Groups["d"].Value;

        Assert.Equal(ids.Count, ids.Distinct().Count());
        Assert.True(
            DateOnly.TryParseExact(reviewed, "yyyy-MM-dd", out var date));
        Assert.True(date <= DateOnly.FromDateTime(DateTime.UtcNow));
    }

    [GeneratedRegex(
        @"(?m)^\| (?<id>T\d+) \| [^|]+ \| [^|]+ \| (?<owasp>[^|]+) \| (?<control>[^|]+) \| `(?<test>\w+)` \|\s*$")]
    private static partial Regex ThreatRow();
    // [end:ch02-controls-test]

    [Fact]
    public void Every_tool_method_declares_a_capability()
    {
        var methods = typeof(HaldenTools).GetMethods(BindingFlags.Public | BindingFlags.Instance | BindingFlags.DeclaredOnly);

        Assert.All(methods, m => Assert.NotNull(m.GetCustomAttribute<CapabilityAttribute>()));
    }
}

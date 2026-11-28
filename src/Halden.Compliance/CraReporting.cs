namespace Halden.Compliance;

public enum ReportKind { ActivelyExploitedVulnerability, SevereIncident }

public sealed record ReportingStep(string Name, DateTimeOffset Due);

/// <summary>
/// The reporting clock in Article 14 of the EU Cyber Resilience Act
/// (Regulation (EU) 2024/2847), as this book reads it. It is a planning aid
/// for your own runbook, not legal advice.
/// </summary>
public static class CraReporting
{
    /// <summary>Reporting obligations (Article 14) apply from 11 September 2026.</summary>
    public static readonly DateTimeOffset ReportingApplies = new(2026, 9, 11, 0, 0, 0, TimeSpan.Zero);

    /// <summary>The main obligations (essential requirements, conformity assessment, CE marking) apply from 11 December 2027.</summary>
    public static readonly DateTimeOffset MainObligationsApply = new(2027, 12, 11, 0, 0, 0, TimeSpan.Zero);

    // [start:cra-clock]
    /// <param name="aware">When the manufacturer became aware.</param>
    /// <param name="fixAvailable">When a corrective or mitigating measure
    /// became available (vulnerabilities only).</param>
    /// <param name="notificationSent">When the 72-hour notification was
    /// actually submitted (incidents only).</param>
    public static IReadOnlyList<ReportingStep> Deadlines(
        ReportKind kind, DateTimeOffset aware,
            DateTimeOffset? fixAvailable = null,
            DateTimeOffset? notificationSent = null)
    {
        var steps = new List<ReportingStep>
        {
            new("Early warning", aware.AddHours(24)),
            new(kind == ReportKind.ActivelyExploitedVulnerability
                ? "Vulnerability notification" : "Incident notification",
                aware.AddHours(72)),
        };

        switch (kind)
        {
            case ReportKind.ActivelyExploitedVulnerability when fixAvailable is
                { } fix:
                // 14 days after a fix or mitigation exists
                steps.Add(new ReportingStep("Final report", fix.AddDays(14)));
                break;
            case ReportKind.SevereIncident when notificationSent is { } sent:
                // one month after the incident notification
                steps.Add(new ReportingStep("Final report", sent.AddMonths(1)));
                break;
        }

        return steps;
    }
    // [end:cra-clock]

    public static bool ReportingObligationsApply(DateTimeOffset at) => at >= ReportingApplies;

    public static bool MainObligationsApplyAt(DateTimeOffset at) => at >= MainObligationsApply;
}

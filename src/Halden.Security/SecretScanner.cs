using System.Text.RegularExpressions;

namespace Halden.Security;

/// <summary>
/// Finds strings that look like credentials. Run it over system prompts,
/// tool descriptions and fixtures in CI. It is a tripwire, not a guarantee:
/// pair it with a real secret scanner on the repo.
/// </summary>
public static partial class SecretScanner
{
    public sealed record Finding(string Kind, string Redacted);

    // [start:secret-scan]
    public static IReadOnlyList<Finding> Find(string text)
    {
        var findings = new List<Finding>();
        foreach (var (kind, regex) in Patterns)
        {
            foreach (Match m in regex.Matches(text))
            {
                var v = m.Value;
                findings.Add(
                    new Finding(kind,
                    v.Length <= 8 ? "***" : v[..4] + "…" + v[^2..]));
            }
        }

        return findings;
    }

    private static readonly (string Kind, Regex Pattern)[] Patterns =
    [
        ("aws-access-key-id", AwsKey()),
        ("private-key-block", PrivateKey()),
        ("jwt", Jwt()),
        ("bearer-token", Bearer()),
        ("generic-api-key", ApiKey()),
        ("connection-string-password", ConnString()),
    ];

    [GeneratedRegex(@"\b(?:AKIA|ASIA)[0-9A-Z]{16}\b")]
    private static partial Regex AwsKey();

    [GeneratedRegex(@"-----BEGIN (?:RSA |EC |OPENSSH )?PRIVATE KEY-----")]
    private static partial Regex PrivateKey();

    [GeneratedRegex(
        @"\beyJ[A-Za-z0-9_-]{8,}\.[A-Za-z0-9_-]{8,}\.[A-Za-z0-9_-]{8,}\b")]
    private static partial Regex Jwt();

    [GeneratedRegex(@"\bBearer\s+[A-Za-z0-9._~+/=-]{20,}")]
    private static partial Regex Bearer();

    [GeneratedRegex(@"\b(?:sk|pk|key)[-_][A-Za-z0-9]{20,}\b")]
    private static partial Regex ApiKey();

    [GeneratedRegex(@"(?i)\b(?:password|pwd)\s*=\s*[^;\s]{4,}")]
    private static partial Regex ConnString();
    // [end:secret-scan]
}

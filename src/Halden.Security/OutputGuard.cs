using System.Text.RegularExpressions;

namespace Halden.Security;

/// <summary>
/// A backstop that removes the output channels an injected instruction
/// typically uses: raw HTML, and links or images (inline, reference-style,
/// autolinked or bare) that point off the allow-list. It is not a sanitiser
/// for arbitrary HTML. Render replies as text and set a Content Security
/// Policy.
/// </summary>
public static partial class OutputGuard
{
    // [start:output-guard]
    public static string
        Sanitize(string reply, IReadOnlySet<string> allowedHosts)
    {
        // 1. No raw HTML at all.
        var text = HtmlTag().Replace(reply, "");

        // 2. Any URL-like token whose host is not allow-listed is removed,
        // wherever it appears: inline links, images, reference definitions,
        // autolinks and bare URLs.
        text = Url()
            .Replace(text,
            m => IsAllowed(m.Value, allowedHosts) ? m.Value : "[link removed]");

        // 3. Protocol-relative targets such as ](//evil.example/x).
        text = ProtocolRelative().Replace(text, "[link removed]");
        return text;
    }

    private static bool
        IsAllowed(string url, IReadOnlySet<string> allowedHosts) =>
        Uri.TryCreate(url, UriKind.Absolute, out var uri)
        && uri.Scheme is "https"
        && allowedHosts.Contains(uri.Host);

    [GeneratedRegex(@"<[^>]{0,2000}>")]
    private static partial Regex HtmlTag();

    [GeneratedRegex(@"\b(?:https?|ftp|data|javascript|file):[^\s)\]>""']+",
        RegexOptions.IgnoreCase)]
    private static partial Regex Url();

    [GeneratedRegex(@"(?<=(?:\(|\[|\]:\s))//[^\s)\]>]+")]
    private static partial Regex ProtocolRelative();
    // [end:output-guard]
}

using System.Diagnostics;
using System.Text;
using Microsoft.Extensions.AI;

namespace Halden.Security;

/// <summary>Confines file access to one directory tree, resolving ".." and symbolic links before deciding.</summary>
public sealed class PathGuard
{
    private readonly string _root;

    public PathGuard(string root)
    {
        _root = ResolveFully(Path.GetFullPath(root)).TrimEnd(Path.DirectorySeparatorChar) + Path.DirectorySeparatorChar;
    }

    // [start:path-guard]
    /// <summary>Returns the real path of <paramref name="requested"/> if,
    /// and only if, it is inside the root.</summary>
    public string Resolve(string requested)
    {
        if (string.IsNullOrWhiteSpace(requested) || requested.Contains('\0'))
            throw new UnauthorizedAccessException("Invalid path.");

        // A relative path is relative to the root, never to the process's
        // working directory.
        var combined = Path.GetFullPath(Path.Combine(_root, requested));
        var real = ResolveFully(combined);

        // Compare with a trailing separator so "/data/reports-evil" does
        // not match "/data/reports".
        var withSeparator = real.TrimEnd(Path.DirectorySeparatorChar)
            + Path.DirectorySeparatorChar;
        if (!withSeparator.StartsWith(_root,
            OperatingSystem.IsWindows() ? StringComparison.OrdinalIgnoreCase
            : StringComparison.Ordinal))
            throw new
                UnauthorizedAccessException(
                "Path is outside the allowed folder.");
        return real;
    }

    /// <summary>Follows symbolic links along every part of the path, one
    /// segment at a time.</summary>
    private static string ResolveFully(string fullPath)
    {
        var root = Path.GetPathRoot(fullPath)!;
        var pending =
            new Queue<string>(
            fullPath[root.Length..].Split(Path.DirectorySeparatorChar,
            StringSplitOptions.RemoveEmptyEntries));
        var current = root;
        var hops = 0;

        while (pending.Count > 0)
        {
            var next = Path.Combine(current, pending.Dequeue());
            FileSystemInfo entry = Directory.Exists(next)
                ? new DirectoryInfo(next) : new FileInfo(next);
            var target = entry.LinkTarget is null ? null
                : entry.ResolveLinkTarget(returnFinalTarget: false);
            if (target is null)
            {
                current = next;
                continue;
            }

            if (++hops > 32) throw new
                UnauthorizedAccessException("Too many links.");
            // Restart from the root with the link's target followed by
            // whatever was still to come.
            var targetFull = Path.GetFullPath(target.FullName);
            var rest = pending.ToArray();
            current = Path.GetPathRoot(targetFull)!;
            pending = new Queue<string>(targetFull[current.Length..]
                .Split(Path.DirectorySeparatorChar,
                    StringSplitOptions.RemoveEmptyEntries).Concat(rest));
        }

        return current;
    }
    // [end:path-guard]
}

public sealed record ProcessResult(int ExitCode, string Output, bool TimedOut, bool OutputTruncated);

/// <summary>
/// Runs an allow-listed program without a shell, with a timeout, an output
/// cap and an empty environment, so a tool that must shell out cannot be
/// talked into running something else or reading your secrets.
/// </summary>
public sealed class BoundedProcess(IReadOnlySet<string> allowedExecutables, TimeSpan timeout, int maxOutputBytes)
{
    // [start:bounded-process]
    public async Task<ProcessResult>
        RunAsync(string executable, IReadOnlyList<string> arguments,
        CancellationToken ct = default)
    {
        if (!allowedExecutables.Contains(executable))
            throw new
                UnauthorizedAccessException(
                $"'{executable}' is not on the allow-list.");

        var psi = new ProcessStartInfo(executable)
        {
            RedirectStandardOutput = true,
            RedirectStandardError = true,
            // no shell: arguments are never parsed for ; | & $( )
            UseShellExecute = false,
        };
        foreach (var a in arguments) psi.ArgumentList.Add(a);
        // the child inherits none of our secrets
        psi.Environment.Clear();
        psi.Environment["PATH"] = "/usr/bin:/bin";

        using var process = Process.Start(psi)
            ?? throw new InvalidOperationException("Could not start process.");
        using var cts = CancellationTokenSource.CreateLinkedTokenSource(ct);
        cts.CancelAfter(timeout);

        var output = new StringBuilder();
        var truncated = false;
        var reading = Task.Run(async () =>
        {
            var buffer = new char[1024];
            int n;
            while ((n =
                await process.StandardOutput.ReadAsync(buffer, cts.Token)) > 0)
            {
                if (output.Length + n > maxOutputBytes)
                {
                    output.Append(buffer, 0,
                        Math.Max(0, maxOutputBytes - output.Length));
                    truncated = true;
                    process.Kill(entireProcessTree: true);
                    return;
                }

                output.Append(buffer, 0, n);
            }
        }, CancellationToken.None);

        try
        {
            await process.WaitForExitAsync(cts.Token);
            await reading;
            return new
                ProcessResult(process.ExitCode, output.ToString(), false,
                truncated);
        }
        catch (OperationCanceledException) when (!ct.IsCancellationRequested)
        {
            process.Kill(entireProcessTree: true);
            await process.WaitForExitAsync(CancellationToken.None);
            try { await reading; } catch (OperationCanceledException) { }
            return new
                ProcessResult(-1, output.ToString(), TimedOut: true, truncated);
        }
        catch (OperationCanceledException)
        {
            // The caller cancelled: do not leave the child running.
            process.Kill(entireProcessTree: true);
            throw;
        }
    }
    // [end:bounded-process]
}

/// <summary>Stops a single slow tool from holding a run open.</summary>
public sealed class TimeoutFunction(AIFunction inner, TimeSpan timeout) : DelegatingAIFunction(inner)
{
    // [start:timeout-fn]
    protected override async ValueTask<object?>
        InvokeCoreAsync(AIFunctionArguments arguments,
        CancellationToken cancellationToken)
    {
        using var cts =
            CancellationTokenSource.CreateLinkedTokenSource(cancellationToken);
        cts.CancelAfter(timeout);
        try
        {
            return await base.InvokeCoreAsync(arguments, cts.Token);
        }
        catch (OperationCanceledException) when
            (!cancellationToken.IsCancellationRequested)
        {
            return $"ERROR: {Name} timed out after {timeout.TotalSeconds:0.#}s.";
        }
    }
    // [end:timeout-fn]
}

/// <summary>Caps how much a tool can put back into the model's context (and onto your bill).</summary>
public sealed class CappedResultFunction(AIFunction inner, int maxChars) : DelegatingAIFunction(inner)
{
    // [start:cap-fn]
    protected override async ValueTask<object?>
        InvokeCoreAsync(AIFunctionArguments arguments,
        CancellationToken cancellationToken)
    {
        var result = await base.InvokeCoreAsync(arguments, cancellationToken);
        var text = ToolText.Of(result);
        return text.Length <= maxChars ? result : text[..maxChars]
            + $"\n[truncated {text.Length - maxChars} characters]";
    }
    // [end:cap-fn]
}

/// <summary>Each tool can fetch only its own secrets. A compromised tool cannot read the others'.</summary>
public sealed class ToolSecretVault(IReadOnlyDictionary<string, IReadOnlyDictionary<string, string>> secretsByTool)
{
    public string Get(string tool, string name) =>
        secretsByTool.TryGetValue(tool, out var secrets) && secrets.TryGetValue(name, out var value)
            ? value
            : throw new UnauthorizedAccessException($"{tool} has no secret named '{name}'.");
}

/// <summary>Limits concurrent agent runs per user, so one user (or one injection loop) cannot starve everyone.</summary>
public sealed class ConcurrencyGate(int maxPerUser)
{
    private readonly System.Collections.Concurrent.ConcurrentDictionary<string, SemaphoreSlim> _gates = new();

    // [start:concurrency-gate]
    public async Task<IDisposable?> TryEnterAsync(string userId)
    {
        var gate =
            _gates.GetOrAdd(userId,
            _ => new SemaphoreSlim(maxPerUser, maxPerUser));
        if (!await gate.WaitAsync(0)) return null;
        return new Releaser(gate);
    }

    private sealed class Releaser(SemaphoreSlim gate) : IDisposable
    {
        private int _released;

        public void Dispose()
        {
            if (Interlocked.Exchange(ref _released, 1) == 0) gate.Release();
        }
    }
    // [end:concurrency-gate]
}

// [start:container-spec]
/// <summary>
/// The arguments for running one tool in a throwaway container: no network,
/// read-only root, no capabilities, no new privileges, a non-root user,
/// memory, CPU and process limits, and one writable scratch mount. This
/// only builds the command line; the book's tests check the arguments, they
/// do not start a container.
/// </summary>
public sealed record
    ContainerRunSpec(string Image, string ScratchDir,
    string MemoryLimit = "256m",
    string Cpus = "0.5", int PidsLimit = 64, string User = "10001:10001")
{
    public IReadOnlyList<string>
        ToDockerArguments(IReadOnlyList<string> command)
    {
        if (!Image.Contains("@sha256:", StringComparison.Ordinal))
            throw new
                ArgumentException(
                $"Pin the image by digest, not by tag: {Image}");

        return
        [
            "run", "--rm",
            "--network", "none",
            "--read-only",
            "--cap-drop", "ALL",
            "--security-opt", "no-new-privileges",
            "--user", User,
            "--memory", MemoryLimit,
            "--cpus", Cpus,
            "--pids-limit",
                PidsLimit.ToString(
                System.Globalization.CultureInfo.InvariantCulture),
            "--mount", $"type=bind,source={ScratchDir},target=/scratch",
            "--tmpfs", "/tmp:rw,noexec,nosuid,size=16m",
            Image,
            .. command,
        ];
    }
}
// [end:container-spec]

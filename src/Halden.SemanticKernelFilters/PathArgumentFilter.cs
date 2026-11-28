using Halden.Security;
using Microsoft.SemanticKernel;

namespace Halden.SemanticKernelFilters;

/// <summary>
/// A Semantic Kernel function-invocation filter that refuses any call whose
/// named path arguments resolve outside an allowed folder. This is the
/// shape of the workaround Microsoft's advisory GHSA-2ww3-72rp-wpp4
/// describes for the file-path argument of the sessions plugin: validate
/// model-chosen arguments before the function body runs.
/// </summary>
public sealed class PathArgumentFilter(PathGuard guard, params string[] argumentNames) : IFunctionInvocationFilter
{
    // [start:sk-filter]
    public async Task
        OnFunctionInvocationAsync(FunctionInvocationContext context,
        Func<FunctionInvocationContext, Task> next)
    {
        foreach (var name in argumentNames)
        {
            if (context.Arguments.TryGetValue(name, out var value)
                && value is not null)
            {
                try
                {
                    guard.Resolve(value.ToString() ?? "");
                }
                catch (UnauthorizedAccessException)
                {
                    throw new
                        KernelException(
                        $"Argument '{name}' is outside the allowed folder.");
                }
            }
        }

        await next(context);
    }
    // [end:sk-filter]
}

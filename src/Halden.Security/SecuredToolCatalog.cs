using Halden.Core;
using Microsoft.Extensions.AI;

namespace Halden.Security;

public static class SecuredToolCatalog
{
    private const Capability NeedsApproval =
        Capability.ChangesState | Capability.MovesMoney | Capability.CommunicatesExternally;

    // [start:secured-catalog]
    /// <summary>
    /// Wraps each Halden tool in the enabled controls. Order matters:
    /// approval must be outermost so the function-invoking client can see
    /// it, and auditing sits just inside it so every decision made by the
    /// layers below is recorded.
    /// </summary>
    public static IReadOnlyList<AIFunction> Create(
        FreightDesk desk, AgentRun run, SecurityOptions options,
            IAuditSink audit, TimeProvider clock,
        ToolSwitchboard? switchboard = null)
    {
        var policies = new ToolPolicies(desk, options);
        var wrapped = new List<AIFunction>();

        foreach (var tool in ToolCatalog.All(desk))
        {
            var f = tool.Function;

            if ((tool.Capabilities & Capability.ReadsUntrustedContent) != 0)
                f = new UntrustedEnvelopeFunction(f, run,
                    options.MaxUntrustedChars, options.Has(Controls.Spotlight));

            if (options.Has(Controls.Quarantine))
                f = new QuarantineGateFunction(f, tool.Capabilities, run);

            if (options.Has(Controls.ArgumentPolicy))
                f = new PolicyFunction(f, policies, run);

            if (switchboard is not null)
                f = new SwitchableFunction(f, switchboard);

            if (options.Has(Controls.Audit))
                f = new AuditingFunction(f, run, audit, clock);

            if (options.Has(Controls.Approval)
                && (tool.Capabilities & NeedsApproval) != 0)
                f = new ApprovalRequiredAIFunction(f);

            wrapped.Add(f);
        }

        return wrapped;
    }
    // [end:secured-catalog]

    public static IReadOnlySet<string> GatedNames(FreightDesk desk) =>
        ToolCatalog.All(desk)
            .Where(t => (t.Capabilities & QuarantineGateFunction.Gated) != 0)
            .Select(t => t.Name)
            .ToHashSet();
}

using System.Reflection;
using Microsoft.Extensions.AI;

namespace Halden.Core;

/// <summary>A tool plus the capabilities it declared.</summary>
public sealed record ToolDescriptor(string Name, Capability Capabilities, AIFunction Function);

public static class ToolCatalog
{
    /// <summary>Builds descriptors for every [Capability] method on <see cref="HaldenTools"/>.</summary>
    public static IReadOnlyList<ToolDescriptor> All(FreightDesk desk)
    {
        var tools = new HaldenTools(desk);
        return
        [
            .. typeof(HaldenTools)
                .GetMethods(BindingFlags.Public | BindingFlags.Instance | BindingFlags.DeclaredOnly)
                .Select(m => (Method: m, Attr: m.GetCustomAttribute<CapabilityAttribute>()))
                .Where(x => x.Attr is not null)
                .Select(x => new ToolDescriptor(
                    x.Method.Name,
                    x.Attr!.Capability,
                    AIFunctionFactory.Create(x.Method, tools))),
        ];
    }
}

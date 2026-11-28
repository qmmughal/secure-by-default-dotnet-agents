using Microsoft.Extensions.AI;

namespace Halden.Security;

public static class SafeTelemetry
{
    // [start:safe-telemetry]
    /// <summary>
    /// Standard gen_ai spans, with prompt and completion capture pinned off
    /// in code. Without the pin, setting
    /// OTEL_INSTRUMENTATION_GENAI_CAPTURE_MESSAGE_CONTENT=true anywhere in
    /// the environment turns capture on, and customer text lands in the
    /// tracing backend.
    /// </summary>
    public static ChatClientBuilder
        UseSafeTelemetry(this ChatClientBuilder builder, string sourceName) =>
        builder.UseOpenTelemetry(sourceName: sourceName,
            configure: c => c.EnableSensitiveData = false);
    // [end:safe-telemetry]
}

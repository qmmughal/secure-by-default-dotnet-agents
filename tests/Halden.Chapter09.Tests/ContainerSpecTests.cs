using Halden.Security;

namespace Halden.Chapter09.Tests;

public class ContainerSpecTests
{
    // [start:ch09-container-test]
    [Fact]
    public void The_container_spec_removes_network_privileges_and_write_access()
    {
        var spec = new ContainerRunSpec(
            "ghcr.io/halden/pdf-tool@sha256:" + new string('a', 64),
                "/var/halden/scratch/run-42");

        var args =
            string.Join(' ',
            spec.ToDockerArguments(["convert", "/scratch/in.pdf"]));

        Assert.Contains("--network none", args);
        Assert.Contains("--read-only", args);
        Assert.Contains("--cap-drop ALL", args);
        Assert.Contains("--security-opt no-new-privileges", args);
        Assert.Contains("--user 10001:10001", args);
        Assert.Contains("--pids-limit 64", args);
        Assert.EndsWith("convert /scratch/in.pdf", args);
    }

    [Fact]
    public void An_image_named_by_tag_is_refused()
    {
        var spec =
            new ContainerRunSpec("ghcr.io/halden/pdf-tool:latest", "/tmp/x");

        Assert.Throws<ArgumentException>(() =>
            spec.ToDockerArguments(["convert"]));
    }
    // [end:ch09-container-test]
}

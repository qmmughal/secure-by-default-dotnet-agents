#!/usr/bin/env bash
# Regenerates the committed SBOMs for the MCP server.
# Run from the repository root, after installing the two tools:
#   dotnet tool install CycloneDX --version 6.3.2 \
#     --tool-path ./.tools
#   dotnet tool install Microsoft.Sbom.DotNetTool --version 4.1.13 \
#     --tool-path ./.tools
set -euo pipefail
TOOLS="${TOOLS:-./.tools}"
PROJECT=src/Halden.McpServer/Halden.McpServer.csproj

# 1. CycloneDX 1.6 JSON from the resolved dependency graph.
"$TOOLS/dotnet-CycloneDX" "$PROJECT" -o sbom \
  -fn halden-mcpserver.cdx.json -F Json \
  -sn Halden.McpServer -sv 1.0.0 -rs -ipr --set-nuget-purl -spv 1.6

# 2. SPDX 2.2 from the published output with Microsoft's sbom-tool.
#    The tool targets .NET 8; with only a newer runtime, let it roll forward.
rm -rf /tmp/halden-drop /tmp/halden-sbom && mkdir -p /tmp/halden-sbom
dotnet publish "$PROJECT" -c Release -o /tmp/halden-drop
DOTNET_ROLL_FORWARD=Major "$TOOLS/sbom-tool" generate \
  -b /tmp/halden-drop -bc src/Halden.McpServer \
  -pn Halden.McpServer -pv 1.0.0 -ps "Halden Freight" \
  -nsb https://halden.example/sbom -m /tmp/halden-sbom
cp /tmp/halden-sbom/_manifest/spdx_2.2/manifest.spdx.json \
  sbom/halden-mcpserver.spdx.json

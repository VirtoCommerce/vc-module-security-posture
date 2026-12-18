using System.Collections.Generic;
using System.Linq;
using System.Threading;
using System.Threading.Tasks;
using Microsoft.Extensions.DependencyInjection;
using ModelContextProtocol.Server;
using VirtoCommerce.MCP.Core;
using VirtoCommerce.MCP.Core.Attributes;
using VirtoCommerce.MCP.Core.Extensions;
using VirtoCommerce.MCP.Core.Models;
using VirtoCommerce.MCP.Core.Services;
using VirtoCommerce.SecurityPosture.Core.Services;

namespace VirtoCommerce.SecurityPosture.MCP;

public static class McpRegistration
{
    public static void Register(IServiceCollection services)
    {
        services.AddHttpContextAccessor();
        services.AddMcpCapabilities<McpAssemblyMarker>();
        services.AddTransient<IFactProvider, McpFactProvider>();
    }
}

/// <summary>The agents' tools as facts: which change data, which need approval, which are switched off.</summary>
public class McpFactProvider(System.IServiceProvider services) : IFactProvider
{
    public string Area => "mcp";

    public async Task<object> CollectAsync(CancellationToken cancellationToken)
    {
        var tools = services.GetServices<McpServerTool>().ToList();
        var availability = services.GetService<IMcpToolAvailabilityService>();
        var disabled = availability is null
            ? new HashSet<string>()
            : await availability.GetDisabledToolNamesAsync(new McpToolAvailabilityContext(McpScopes.Admin));
        var all = disabled.Contains("*");
        return new Dictionary<string, object>
        {
            ["installed"] = true,
            ["tools"] = tools.Select(t => (object)new Dictionary<string, object>
            {
                ["name"] = t.ProtocolTool.Name,
                ["readOnly"] = t.ProtocolTool.Annotations?.ReadOnlyHint ?? false,
                ["destructive"] = t.ProtocolTool.Annotations?.DestructiveHint ?? false,
                ["requiresApproval"] = t.Metadata.OfType<McpRequiresApprovalAttribute>().Any() || t.Metadata.OfType<McpRequiresConfirmationAttribute>().Any(),
                ["enabled"] = !all && !disabled.Contains(t.ProtocolTool.Name),
            }).ToList(),
        };
    }
}

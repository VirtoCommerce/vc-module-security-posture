using System;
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

/// <summary>
/// The agents' tools as facts: which change data, which need approval, which are switched off. Only the tools approval
/// applies to are listed: an approval tool is itself a person's decision, and a scope without approvers other than admin
/// (a buyer scope such as ucp) can't hold a call for approval, its tools act for the signed-in buyer.
/// </summary>
public class McpFactProvider(System.IServiceProvider services) : IFactProvider
{
    private const string AllTools = "*";

    public string Area => "mcp";

    public async Task<object> CollectAsync(CancellationToken cancellationToken)
    {
        var tools = services.GetServices<McpServerTool>().ToList();
        var availability = services.GetService<IMcpToolAvailabilityService>();
        var scopes = services.GetService<IMcpScopeRegistry>()?.Scopes.ToList() is { Count: > 0 } registered ? registered : [new McpScope { Name = McpScopes.Admin }];

        // a tool is switched off per scope: Agent activity switches the UCP tools off in the ucp scope, not in admin
        var disabledByScope = new Dictionary<string, IReadOnlySet<string>>(StringComparer.OrdinalIgnoreCase);
        foreach (var name in scopes.Select(x => x.Name))
        {
            disabledByScope[name] = availability is null
                ? new HashSet<string>()
                : await availability.GetDisabledToolNamesAsync(new McpToolAvailabilityContext(name));
        }

        return new Dictionary<string, object>
        {
            ["installed"] = true,
            ["tools"] = tools.Where(t => ApprovalApplies(t, scopes)).Select(t => (object)new Dictionary<string, object>
            {
                ["name"] = t.ProtocolTool.Name,
                ["readOnly"] = t.ProtocolTool.Annotations?.ReadOnlyHint ?? false,
                ["destructive"] = t.ProtocolTool.Annotations?.DestructiveHint ?? false,
                ["requiresApproval"] = t.Metadata.OfType<McpRequiresApprovalAttribute>().Any() || t.Metadata.OfType<McpRequiresConfirmationAttribute>().Any(),
                ["enabled"] = IsEnabled(t, scopes, disabledByScope),
            }).ToList(),
        };
    }

    /// <summary>Approval applies to a tool that isn't an approval tool and is served in admin or in a scope with approvers.</summary>
    public static bool ApprovalApplies(McpServerTool tool, IList<McpScope> scopes)
    {
        if (IsApprovalTool(tool))
        {
            return false;
        }
        var served = scopes.Where(x => tool.IsInMcpScope(x.Name)).ToList();
        return served.Count == 0 || served.Any(x => x.SupportsApproval || string.Equals(x.Name, McpScopes.Admin, StringComparison.OrdinalIgnoreCase));
    }

    // McpApprovalToolAttribute comes with newer MCP modules: matched by name, so older ones still load this module
    private static bool IsApprovalTool(McpServerTool tool) => tool.Metadata.Any(x => x.GetType().Name == "McpApprovalToolAttribute");

    /// <summary>
    /// On in at least one scope that serves it, as the MCP module serves tools: in the scopes it names, and an approval
    /// tool only where the scope has approvers. A tool that names no scope of this installation counts as admin's.
    /// </summary>
    public static bool IsEnabled(McpServerTool tool, IList<McpScope> scopes, IDictionary<string, IReadOnlySet<string>> disabledByScope)
    {
        var approvalTool = IsApprovalTool(tool);
        var served = scopes.Where(x => tool.IsInMcpScope(x.Name) && (!approvalTool || x.SupportsApproval)).Select(x => x.Name).ToList();
        if (served.Count == 0)
        {
            served = [McpScopes.Admin];
        }
        return served.Any(scope =>
            !disabledByScope.TryGetValue(scope, out var disabled) || (!disabled.Contains(AllTools) && !disabled.Contains(tool.ProtocolTool.Name)));
    }
}

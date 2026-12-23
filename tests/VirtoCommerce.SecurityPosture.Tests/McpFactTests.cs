using System;
using System.Collections.Generic;
using ModelContextProtocol.Server;
using VirtoCommerce.MCP.Core.Attributes;
using VirtoCommerce.MCP.Core.Models;
using VirtoCommerce.SecurityPosture.MCP;
using Xunit;

namespace VirtoCommerce.SecurityPosture.Tests;

/// <summary>VC-AI-002 reads which MCP tools are switched off: per scope, as Agent activity switches them.</summary>
public class McpFactTests
{
    private static readonly McpScope[] _scopes = [new() { Name = "admin", ApprovalPermission = "mcp:approve" }, new() { Name = "ucp" }];

    private static McpServerTool Tool(string name, params string[] scopes) =>
        McpServerTool.Create(() => name, new McpServerToolCreateOptions { Name = name, Metadata = [new McpScopeAttribute(scopes)] });

    private static Dictionary<string, IReadOnlySet<string>> Disabled(string[] admin, string[] ucp) => new(StringComparer.OrdinalIgnoreCase)
    {
        ["admin"] = new HashSet<string>(admin),
        ["ucp"] = new HashSet<string>(ucp),
    };

    [Fact]
    public void ToolSwitchedOffInItsOwnScope_IsOff()
    {
        var cart = Tool("create_cart", "ucp");

        Assert.True(McpFactProvider.IsEnabled(cart, _scopes, Disabled([], [])));
        // the admin scope never served it: switching it off there changes nothing, switching it off in ucp does
        Assert.True(McpFactProvider.IsEnabled(cart, _scopes, Disabled(["create_cart"], [])));
        Assert.False(McpFactProvider.IsEnabled(cart, _scopes, Disabled([], ["create_cart"])));
        Assert.False(McpFactProvider.IsEnabled(cart, _scopes, Disabled([], ["*"])));
    }

    [Fact]
    public void ToolOfSeveralScopes_IsOnWhileOneScopeServesIt_AndAToolWithoutAScopeCountsAsAdmin()
    {
        var both = Tool("search", "admin", "ucp");
        Assert.True(McpFactProvider.IsEnabled(both, _scopes, Disabled(["search"], [])));
        Assert.False(McpFactProvider.IsEnabled(both, _scopes, Disabled(["search"], ["search"])));

        var unscoped = Tool("legacy");
        Assert.True(McpFactProvider.IsEnabled(unscoped, _scopes, Disabled([], ["legacy"])));
        Assert.False(McpFactProvider.IsEnabled(unscoped, _scopes, Disabled(["legacy"], [])));
    }

    [Fact]
    public void ApprovalTool_CountsOnlyInScopesWithApprovers()
    {
        // served for every scope by name, but the MCP module shows it only where the scope has approvers (admin here)
        var reject = McpServerTool.Create(() => "x", new McpServerToolCreateOptions
        {
            Name = "reject_pending_change",
            Metadata = [new McpScopeAttribute("admin", "ucp"), new McpApprovalToolAttribute()],
        });

        Assert.False(McpFactProvider.IsEnabled(reject, _scopes, Disabled(["reject_pending_change"], [])));
        Assert.True(McpFactProvider.IsEnabled(reject, _scopes, Disabled([], [])));
    }

    /// <summary>Stands in for the MCP module's attribute of the same name, which the module matches by name.</summary>
    [AttributeUsage(AttributeTargets.Method)]
    private sealed class McpApprovalToolAttribute : Attribute;
}

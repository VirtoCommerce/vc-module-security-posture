using Microsoft.Extensions.DependencyInjection;
using VirtoCommerce.MCP.Core.Extensions;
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

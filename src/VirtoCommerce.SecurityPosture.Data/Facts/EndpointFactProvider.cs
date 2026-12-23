using System;
using System.Collections.Generic;
using System.Linq;
using System.Net.Http;
using System.Threading;
using System.Threading.Tasks;
using Microsoft.AspNetCore.Hosting.Server;
using Microsoft.AspNetCore.Hosting.Server.Features;
using Microsoft.Extensions.Configuration;
using VirtoCommerce.SecurityPosture.Core.Services;

namespace VirtoCommerce.SecurityPosture.Data.Facts;

/// <summary>Self-probe of public endpoints on the installation's own address.</summary>
public class EndpointFactProvider(IServer server, IConfiguration configuration, IHttpClientFactory httpClientFactory) : IFactProvider
{
    private static readonly TimeSpan ProbeTimeout = TimeSpan.FromSeconds(5);

    public string Area => "endpoints";

    public async Task<object> CollectAsync(CancellationToken cancellationToken)
    {
        var baseUrl = configuration["SecurityPosture:SelfUrl"]
            ?? server.Features.Get<IServerAddressesFeature>()?.Addresses.FirstOrDefault()?.Replace("://+", "://localhost").Replace("://*", "://localhost").Replace("://[::]", "://localhost").Replace("://0.0.0.0", "://localhost");
        var result = new Dictionary<string, object>();
        foreach (var (name, path) in new[] { ("docs", "/docs/index.html"), ("graphQLPlayground", "/ui/playground"), ("health", "/health") })
        {
            result[name] = await ProbeAsync(baseUrl, path, cancellationToken);
        }
        return result;
    }

    private async Task<object> ProbeAsync(string baseUrl, string path, CancellationToken cancellationToken)
    {
        if (string.IsNullOrEmpty(baseUrl))
        {
            return new Dictionary<string, object> { ["status"] = 0L, ["probed"] = false };
        }
        try
        {
            using var client = httpClientFactory.CreateClient("SecurityPosture.Probe");
            client.Timeout = ProbeTimeout;
            using var response = await client.GetAsync(baseUrl.TrimEnd('/') + path, cancellationToken);
            return new Dictionary<string, object> { ["status"] = (long)(int)response.StatusCode, ["probed"] = true };
        }
        catch
        {
            return new Dictionary<string, object> { ["status"] = 0L, ["probed"] = false };
        }
    }
}

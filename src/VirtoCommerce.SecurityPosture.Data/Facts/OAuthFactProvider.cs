using System.Collections.Generic;
using System.Linq;
using System.Threading;
using System.Threading.Tasks;
using Microsoft.Extensions.Configuration;
using VirtoCommerce.SecurityPosture.Core.Services;

namespace VirtoCommerce.SecurityPosture.Data.Facts;

/// <summary>OAuth self-registration and data protection, from configuration.</summary>
public class OAuthFactProvider(IConfiguration configuration) : IFactProvider
{
    public string Area => "oauth";

    public Task<object> CollectAsync(CancellationToken cancellationToken)
    {
        var cimd = configuration.GetSection("Authorization:ClientRegistration:ClientIdMetadataDocuments");
        var hosts = cimd.GetSection("AllowedHosts").GetChildren().Select(c => (object)c.Value).Where(v => v is not null).ToList();
        return Task.FromResult<object>(new Dictionary<string, object>
        {
            ["clientIdMetadataDocuments"] = new Dictionary<string, object>
            {
                ["enabled"] = !bool.TryParse(cimd["Enabled"], out var e) || e,
                ["allowedHosts"] = hosts,
            },
            ["dynamicRegistration"] = bool.TryParse(configuration["Authorization:ClientRegistration:DynamicRegistration:Enabled"], out var d) && d,
        });
    }
}

using System.Collections.Generic;
using System.Threading;
using System.Threading.Tasks;
using Microsoft.Extensions.Configuration;
using VirtoCommerce.SecurityPosture.Core.Services;

namespace VirtoCommerce.SecurityPosture.Data.Facts;

/// <summary>Data protection capabilities of this platform version.</summary>
public class DataFactProvider(IConfiguration configuration) : IFactProvider
{
    public string Area => "data";

    public Task<object> CollectAsync(CancellationToken cancellationToken)
    {
        return Task.FromResult<object>(new Dictionary<string, object>
        {
            // SecureString settings are stored as plain text up to platform 3.1107.
            ["secureSettingsEncrypted"] = false,
            ["dataProtectionKeysShared"] = !string.IsNullOrEmpty(configuration.GetConnectionString("RedisConnectionString")),
        });
    }
}

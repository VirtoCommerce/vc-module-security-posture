using System;
using System.Collections.Generic;
using System.Threading;
using System.Threading.Tasks;
using Microsoft.AspNetCore.Hosting;
using Microsoft.Extensions.Configuration;
using VirtoCommerce.Platform.Core.Common;
using VirtoCommerce.SecurityPosture.Core.Services;

namespace VirtoCommerce.SecurityPosture.Data.Facts;

/// <summary>Environment, version and host filtering.</summary>
public class InstallationFactProvider(IWebHostEnvironment environment, IConfiguration configuration) : IFactProvider
{
    public string Area => "installation";

    public Task<object> CollectAsync(CancellationToken cancellationToken)
    {
        return Task.FromResult<object>(new Dictionary<string, object>
        {
            ["environment"] = environment.EnvironmentName,
            ["platformVersion"] = PlatformVersion.CurrentVersion.ToString(),
            ["allowedHosts"] = configuration["AllowedHosts"] ?? "*",
            ["forwardedHeaders"] = string.Equals(Environment.GetEnvironmentVariable("ASPNETCORE_FORWARDEDHEADERS_ENABLED"), "true", StringComparison.OrdinalIgnoreCase),
        });
    }
}

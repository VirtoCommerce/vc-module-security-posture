using System.Collections.Generic;
using System.Threading;
using System.Threading.Tasks;
using Microsoft.Extensions.Configuration;
using VirtoCommerce.SecurityPosture.Core.Services;

namespace VirtoCommerce.SecurityPosture.Data.Facts;

/// <summary>An allowlist of configuration values. Secrets are never read.</summary>
public class ConfigurationFactProvider(IConfiguration configuration) : IFactProvider
{
    public string Area => "configuration";

    public Task<object> CollectAsync(CancellationToken cancellationToken)
    {
        bool Bool(string key, bool fallback) => bool.TryParse(configuration[key], out var b) ? b : fallback;
        long Long(string key, long fallback) => long.TryParse(configuration[key], out var l) ? l : fallback;

        return Task.FromResult<object>(new Dictionary<string, object>
        {
            ["swaggerEnabled"] = Bool("VirtoCommerce:Swagger:Enable", true),
            ["graphQLPlaygroundEnabled"] = Bool("VirtoCommerce:GraphQLPlayground:Enable", true),
            ["crudMaxResultWindow"] = Long("Crud:MaxResultWindow", int.MaxValue),
            // xAPI query limits; 0 means no limit
            ["graphQLComplexityValidationEnabled"] = Bool("VirtoCommerce:GraphQLComplexityValidation:Enable", false),
            ["graphQLMaxDepth"] = Long("VirtoCommerce:GraphQLComplexityValidation:MaxDepth", 0),
            ["graphQLMaxComplexity"] = Long("VirtoCommerce:GraphQLComplexityValidation:MaxComplexity", 0),
            ["refreshProbingFolderOnStart"] = Bool("VirtoCommerce:RefreshProbingFolderOnStart", true),
            ["allowInsecureHttp"] = Bool("VirtoCommerce:AllowInsecureHttp", false),
            ["demoCredentialsSet"] = !string.IsNullOrEmpty(configuration["VirtoCommerce:DemoCredentials"]),
            ["privateKeyPasswordIsDefault"] = configuration["Auth:PrivateKeyPassword"] == "virto",
            ["redisConfigured"] = !string.IsNullOrEmpty(configuration.GetConnectionString("RedisConnectionString")),
            // revoked tokens stop working at once only when the platform checks each token against the database
            ["tokenStorageValidation"] = Bool("Authorization:EnablePersistentStorageTokenValidation", false),
        });
    }
}

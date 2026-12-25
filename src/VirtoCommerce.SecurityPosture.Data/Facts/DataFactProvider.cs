using System.Collections.Generic;
using System.Threading;
using System.Threading.Tasks;
using Microsoft.Extensions.Configuration;
using VirtoCommerce.Platform.Core.Common;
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
            // no platform version encrypts SecureString settings at rest yet
            ["secureSettingsEncrypted"] = false,
            // the API returns a mask instead of their values since 3.1119.0 (Stable 16: 3.1076.33)
            ["secureSettingsMasked"] = PlatformVersion.CurrentVersion is { } v && MasksSecureSettings(v.Major, v.Minor, v.Patch),
            ["dataProtectionKeysShared"] = !string.IsNullOrEmpty(configuration.GetConnectionString("RedisConnectionString")),
        });
    }

    /// <summary>
    /// Whether this platform version returns a mask instead of secret setting values (VCST-7333): Edge 3.1119.0 and
    /// later, and Stable 16 from its hotfix 3.1076.33.
    /// </summary>
    public static bool MasksSecureSettings(int major, int minor, int patch)
    {
        if (major != PlatformMajor)
        {
            return major > PlatformMajor;
        }
        return minor >= FirstMaskingEdgeMinor || (minor == Stable16Minor && patch >= FirstMaskingStable16Patch);
    }

    private const int PlatformMajor = 3;
    private const int FirstMaskingEdgeMinor = 1119;
    private const int Stable16Minor = 1076;
    private const int FirstMaskingStable16Patch = 33;
}

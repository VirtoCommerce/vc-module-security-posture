using System;
using System.Collections.Generic;
using System.Threading;
using System.Threading.Tasks;
using VirtoCommerce.Platform.Core.Settings;
using VirtoCommerce.SecurityPosture.Core.Services;

namespace VirtoCommerce.SecurityPosture.Data.Facts;

/// <summary>Global platform settings, except secret ones (only "is set" is recorded for them).</summary>
public class SettingsFactProvider(ISettingsManager settingsManager) : IFactProvider
{
    public string Area => "settings";

    public async Task<object> CollectAsync(CancellationToken cancellationToken)
    {
        var global = new Dictionary<string, object>();
        var secretsSet = new Dictionary<string, object>();
        foreach (var descriptor in settingsManager.AllRegisteredSettings)
        {
            if (descriptor.IsDictionary)
            {
                continue;
            }
            try
            {
                var setting = await settingsManager.GetObjectSettingAsync(descriptor.Name);
                var value = setting.Value ?? setting.DefaultValue;
                if (descriptor.ValueType == SettingValueType.SecureString)
                {
                    secretsSet[descriptor.Name] = value is string s && s.Length > 0;
                    continue;
                }
                global[descriptor.Name] = value switch
                {
                    int i => (long)i,
                    decimal d => (double)d,
                    DateTime dt => dt.ToString("O"),
                    _ => value,
                };
            }
            catch
            {
                // a setting that can't be read is left out
            }
        }
        return new Dictionary<string, object> { ["global"] = global, ["secretsSet"] = secretsSet };
    }
}

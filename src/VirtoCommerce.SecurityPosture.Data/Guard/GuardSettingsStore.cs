using System;
using System.Collections.Generic;
using System.Globalization;
using System.Linq;
using System.Threading.Tasks;
using VirtoCommerce.Platform.Core.Settings;
using VirtoCommerce.SecurityPosture.Core.Models;
using GuardSettings = VirtoCommerce.SecurityPosture.Core.ModuleConstants.Settings.Guard;

namespace VirtoCommerce.SecurityPosture.Data.Guard;

/// <summary>The guard settings as the guard reads them.</summary>
public class GuardConfig
{
    public GuardMode Mode { get; set; } = GuardMode.Observe;
    public IList<string> Operators { get; set; } = [];
    public IList<string> TrustedClients { get; set; } = [];

    public bool IsOperator(string userName) =>
        !string.IsNullOrEmpty(userName) && Operators.Contains(userName, StringComparer.OrdinalIgnoreCase);

    public bool IsTrustedClient(string clientId) =>
        !string.IsNullOrEmpty(clientId) && TrustedClients.Contains(clientId, StringComparer.OrdinalIgnoreCase);
}

/// <summary>Reads and writes the guard settings (Security Posture|Guard) through the platform settings manager.</summary>
public class GuardSettingsStore(ISettingsManager settingsManager)
{
    private static readonly char[] _listSeparators = [',', ';', '\n'];

    public async Task<GuardConfig> ReadAsync()
    {
        var descriptors = GuardSettings.AllGuardSettings.ToList();
        var entries = (await settingsManager.GetObjectSettingsAsync(descriptors.Select(x => x.Name).ToList()))
            .Where(x => x is not null)
            .GroupBy(x => x.Name, StringComparer.OrdinalIgnoreCase)
            .ToDictionary(g => g.Key, g => g.First(), StringComparer.OrdinalIgnoreCase);

        object Value(SettingDescriptor descriptor) =>
            entries.TryGetValue(descriptor.Name, out var entry) ? entry.Value ?? entry.DefaultValue ?? descriptor.DefaultValue : descriptor.DefaultValue;

        return new GuardConfig
        {
            Mode = ParseMode(Value(GuardSettings.Mode)),
            Operators = ToList(Value(GuardSettings.Operators)),
            TrustedClients = ToList(Value(GuardSettings.TrustedClients)),
        };
    }

    /// <summary>The mode a setting value names; anything unknown reads as the default (Observe).</summary>
    public static GuardMode ParseMode(object value) =>
        Enum.TryParse<GuardMode>(Convert.ToString(value, CultureInfo.InvariantCulture), ignoreCase: true, out var mode)
        && Enum.IsDefined(mode) && !int.TryParse(Convert.ToString(value, CultureInfo.InvariantCulture), out _)
            ? mode
            : GuardMode.Observe;

    public async Task WriteModeAsync(GuardMode mode)
    {
        var entry = await settingsManager.GetObjectSettingAsync(GuardSettings.Mode.Name);
        entry.Value = mode.ToString();
        await settingsManager.SaveObjectSettingsAsync([entry]);
    }

    public async Task WriteOperatorsAsync(IEnumerable<string> operators)
    {
        var entry = await settingsManager.GetObjectSettingAsync(GuardSettings.Operators.Name);
        entry.Value = string.Join(",", (operators ?? []).Where(x => !string.IsNullOrWhiteSpace(x)).Select(x => x.Trim()).Distinct(StringComparer.OrdinalIgnoreCase));
        await settingsManager.SaveObjectSettingsAsync([entry]);
    }

    internal static IList<string> ToList(object value) =>
        (Convert.ToString(value, CultureInfo.InvariantCulture) ?? string.Empty)
            .Split(_listSeparators, StringSplitOptions.RemoveEmptyEntries | StringSplitOptions.TrimEntries)
            .Distinct(StringComparer.OrdinalIgnoreCase)
            .ToList();
}

using System;
using System.Collections.Generic;
using System.Globalization;
using System.Linq;
using System.Threading.Tasks;
using Microsoft.Extensions.Configuration;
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

/// <summary>
/// Reads and writes the guard settings (Security Posture|Guard) through the platform settings manager. Permanent operators
/// come from the configuration (appsettings or environment), so only someone who controls the server changes them.
/// </summary>
public class GuardSettingsStore(ISettingsManager settingsManager, IConfiguration configuration)
{
    /// <summary>"SecurityPosture:Guard:Operators": a JSON array of user names, or one comma-separated string.</summary>
    public const string OperatorsConfigKey = "SecurityPosture:Guard:Operators";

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
            Operators = ReadOperators(configuration),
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

    /// <summary>The permanent operators the configuration names, as an array or a comma-separated string.</summary>
    public static IList<string> ReadOperators(IConfiguration configuration)
    {
        var section = configuration?.GetSection(OperatorsConfigKey);
        if (section is null)
        {
            return [];
        }
        var values = section.Value is not null ? [section.Value] : section.GetChildren().Select(x => x.Value);
        return ToList(string.Join(",", values.Where(x => !string.IsNullOrWhiteSpace(x))));
    }

    internal static IList<string> ToList(object value) =>
        (Convert.ToString(value, CultureInfo.InvariantCulture) ?? string.Empty)
            .Split(_listSeparators, StringSplitOptions.RemoveEmptyEntries | StringSplitOptions.TrimEntries)
            .Distinct(StringComparer.OrdinalIgnoreCase)
            .ToList();
}

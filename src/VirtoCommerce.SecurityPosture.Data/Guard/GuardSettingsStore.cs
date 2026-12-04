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
    public GuardLevel Level { get; set; }
    public DateTime? LockdownUntil { get; set; }
    public IList<string> BreakGlassUsers { get; set; } = [];
    public IList<string> TrustedClients { get; set; } = [];
    public int PermitMinutes { get; set; }
    public int LockdownHours { get; set; }
    public bool CustomMode { get; set; }
    public IDictionary<string, GuardAction> CustomActions { get; set; } = new Dictionary<string, GuardAction>(StringComparer.OrdinalIgnoreCase);

    /// <summary>What a rule does now: the operator's choice in custom mode (below lockdown), otherwise the rule's action at the level.</summary>
    public GuardAction ActionFor(GuardRule rule, GuardLevel level) =>
        CustomMode && level != GuardLevel.Lockdown && CustomActions.TryGetValue(rule.Id, out var custom) ? custom : GuardRuleParser.ActionFor(rule, level);

    public bool IsBreakGlass(string userName) =>
        !string.IsNullOrEmpty(userName) && BreakGlassUsers.Contains(userName, StringComparer.OrdinalIgnoreCase);

    public bool IsTrustedClient(string clientId) =>
        !string.IsNullOrEmpty(clientId) && TrustedClients.Contains(clientId, StringComparer.OrdinalIgnoreCase);

    /// <summary>The level in force: a lockdown whose time is up counts as Strict until the maintenance job ends it.</summary>
    public GuardLevel EffectiveLevel(DateTime now) =>
        Level == GuardLevel.Lockdown && LockdownUntil is { } until && until <= now ? GuardLevel.Strict : Level;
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

        var level = ToInt(Value(GuardSettings.Level), GuardSettings.DefaultLevel);
        return new GuardConfig
        {
            Level = Enum.IsDefined(typeof(GuardLevel), level) ? (GuardLevel)level : (GuardLevel)GuardSettings.DefaultLevel,
            LockdownUntil = ToDate(Value(GuardSettings.LockdownUntil)),
            BreakGlassUsers = ToList(Value(GuardSettings.BreakGlassUsers)),
            TrustedClients = ToList(Value(GuardSettings.TrustedClients)),
            PermitMinutes = Math.Max(1, ToInt(Value(GuardSettings.PermitMinutes), GuardSettings.DefaultPermitMinutes)),
            LockdownHours = Math.Max(1, ToInt(Value(GuardSettings.LockdownHours), GuardSettings.DefaultLockdownHours)),
            CustomMode = ToBool(Value(GuardSettings.CustomMode)),
            CustomActions = ParseActions(Value(GuardSettings.CustomActions)),
        };
    }

    /// <summary>Writes custom mode and the action per rule.</summary>
    public async Task WriteCustomAsync(bool enabled, IDictionary<string, GuardAction> actions)
    {
        var modeEntry = await settingsManager.GetObjectSettingAsync(GuardSettings.CustomMode.Name);
        modeEntry.Value = enabled;
        var actionsEntry = await settingsManager.GetObjectSettingAsync(GuardSettings.CustomActions.Name);
        actionsEntry.Value = FormatActions(actions);
        await settingsManager.SaveObjectSettingsAsync([modeEntry, actionsEntry]);
    }

    internal static string FormatActions(IDictionary<string, GuardAction> actions) =>
        string.Join(";", (actions ?? new Dictionary<string, GuardAction>()).OrderBy(x => x.Key, StringComparer.OrdinalIgnoreCase).Select(x => $"{x.Key}={x.Value}"));

    internal static IDictionary<string, GuardAction> ParseActions(object value)
    {
        var result = new Dictionary<string, GuardAction>(StringComparer.OrdinalIgnoreCase);
        foreach (var pair in (Convert.ToString(value, CultureInfo.InvariantCulture) ?? string.Empty).Split(_listSeparators, StringSplitOptions.RemoveEmptyEntries | StringSplitOptions.TrimEntries))
        {
            var parts = pair.Split('=', 2, StringSplitOptions.TrimEntries);
            if (parts.Length == 2 && parts[0].Length > 0 && Enum.TryParse<GuardAction>(parts[1], true, out var action) && Enum.IsDefined(action))
            {
                result[parts[0]] = action;
            }
        }
        return result;
    }

    private static bool ToBool(object value) => value switch
    {
        bool b => b,
        string s => bool.TryParse(s, out var parsed) && parsed,
        _ => false,
    };

    /// <summary>Writes the level and the lockdown end (null clears it); a chosen level ends custom mode unless asked to keep it.</summary>
    public async Task WriteLevelAsync(GuardLevel level, DateTime? lockdownUntil, bool keepCustomMode = false)
    {
        var levelEntry = await settingsManager.GetObjectSettingAsync(GuardSettings.Level.Name);
        levelEntry.Value = (int)level;
        var untilEntry = await settingsManager.GetObjectSettingAsync(GuardSettings.LockdownUntil.Name);
        untilEntry.Value = lockdownUntil;
        var entries = new List<ObjectSettingEntry> { levelEntry, untilEntry };
        if (!keepCustomMode)
        {
            var modeEntry = await settingsManager.GetObjectSettingAsync(GuardSettings.CustomMode.Name);
            modeEntry.Value = false;
            entries.Add(modeEntry);
        }
        await settingsManager.SaveObjectSettingsAsync(entries);
    }

    internal static IList<string> ToList(object value) =>
        (Convert.ToString(value, CultureInfo.InvariantCulture) ?? string.Empty)
            .Split(_listSeparators, StringSplitOptions.RemoveEmptyEntries | StringSplitOptions.TrimEntries)
            .Distinct(StringComparer.OrdinalIgnoreCase)
            .ToList();

    private static int ToInt(object value, int fallback)
    {
        try
        {
            return value is null ? fallback : Convert.ToInt32(value, CultureInfo.InvariantCulture);
        }
        catch (Exception ex) when (ex is FormatException or InvalidCastException or OverflowException)
        {
            return fallback;
        }
    }

    private static DateTime? ToDate(object value) => value switch
    {
        DateTime d => DateTime.SpecifyKind(d, d.Kind == DateTimeKind.Unspecified ? DateTimeKind.Utc : d.Kind).ToUniversalTime(),
        DateTimeOffset o => o.UtcDateTime,
        string s when DateTime.TryParse(s, CultureInfo.InvariantCulture, DateTimeStyles.AdjustToUniversal | DateTimeStyles.AssumeUniversal, out var parsed) => parsed,
        _ => null,
    };
}

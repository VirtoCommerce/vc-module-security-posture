using System;
using System.Collections.Generic;
using System.Globalization;
using System.Linq;
using System.Threading.Tasks;
using VirtoCommerce.Platform.Core.Settings;

namespace VirtoCommerce.SecurityPosture.Data.Facts;

/// <summary>Whether the Account Lockout module locks inactive backoffice accounts, read from its settings because the module is optional.</summary>
public static class InactivityLockoutFacts
{
    public const string JobEnabledSetting = "AccountLockout.JobEnabled";

    private const string SettingPrefix = "AccountLockout.Inactivity";
    private const string DefaultPolicy = "DefaultPolicy";
    private const string LockMode = "Lock";
    private const string NoWarnings = "none";

    private static readonly string[] BackofficeUserTypes = ["Administrator", "Manager"];

    public static IEnumerable<string> SettingNames =>
        BackofficeUserTypes
            .Append(DefaultPolicy)
            .SelectMany(x => new[] { ModeName(x), DaysUntilLockName(x), WarningDaysName(x) })
            .Prepend(JobEnabledSetting);

    public static async Task<IReadOnlyDictionary<string, object>> ReadSettingValuesAsync(ISettingsManager settingsManager)
    {
        ArgumentNullException.ThrowIfNull(settingsManager);

        var registered = settingsManager.AllRegisteredSettings.Select(x => x.Name).ToHashSet(StringComparer.OrdinalIgnoreCase);
        var values = new Dictionary<string, object>(StringComparer.OrdinalIgnoreCase);

        foreach (var name in SettingNames.Where(registered.Contains))
        {
            var setting = await settingsManager.GetObjectSettingAsync(name);
            values[name] = setting.Value ?? setting.DefaultValue;
        }

        return values;
    }

    public static InactivityLockout Evaluate(IReadOnlyDictionary<string, object> values)
    {
        if (!values.TryGetValue(JobEnabledSetting, out var jobEnabled) || !Convert.ToBoolean(jobEnabled, CultureInfo.InvariantCulture))
        {
            return InactivityLockout.Off;
        }

        var inactiveDays = 0;

        foreach (var userType in BackofficeUserTypes)
        {
            if (!IsLockMode(values, userType)
                || !TryGetDaysUntilLock(values, userType, out var days)
                || !AreWarningDaysBeforeLock(GetOwnOrDefaultPolicyValue(values, WarningDaysName, userType), days))
            {
                return InactivityLockout.Off;
            }

            inactiveDays = Math.Max(inactiveDays, days);
        }

        return new InactivityLockout(true, inactiveDays);
    }

    private static bool IsLockMode(IReadOnlyDictionary<string, object> values, string userType)
    {
        return string.Equals(values.GetValueOrDefault(ModeName(userType))?.ToString(), LockMode, StringComparison.OrdinalIgnoreCase);
    }

    private static bool TryGetDaysUntilLock(IReadOnlyDictionary<string, object> values, string userType, out int days)
    {
        return int.TryParse(GetOwnOrDefaultPolicyValue(values, DaysUntilLockName, userType), NumberStyles.Integer, CultureInfo.InvariantCulture, out days) && days > 0;
    }

    private static string GetOwnOrDefaultPolicyValue(IReadOnlyDictionary<string, object> values, Func<string, string> settingName, string userType)
    {
        var value = values.GetValueOrDefault(settingName(userType))?.ToString();

        return string.IsNullOrWhiteSpace(value)
            ? values.GetValueOrDefault(settingName(DefaultPolicy))?.ToString()
            : value;
    }

    private static bool AreWarningDaysBeforeLock(string warningDays, int daysUntilLock)
    {
        if (string.IsNullOrWhiteSpace(warningDays) || warningDays.Trim().Equals(NoWarnings, StringComparison.OrdinalIgnoreCase))
        {
            return true;
        }

        foreach (var part in warningDays.Split([',', ';', ' '], StringSplitOptions.RemoveEmptyEntries))
        {
            if (!int.TryParse(part, NumberStyles.Integer, CultureInfo.InvariantCulture, out var day) || day <= 0 || day >= daysUntilLock)
            {
                return false;
            }
        }

        return true;
    }

    private static string ModeName(string userType) => $"{SettingPrefix}.{userType}.Mode";

    private static string DaysUntilLockName(string userType) => $"{SettingPrefix}.{userType}.DaysUntilLock";

    private static string WarningDaysName(string userType) => $"{SettingPrefix}.{userType}.WarningDays";
}

public sealed record InactivityLockout(bool Enabled, int InactiveDays)
{
    public static InactivityLockout Off { get; } = new(false, 0);
}

using System;
using System.Collections.Generic;
using System.Globalization;
using System.Linq;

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

    /// <param name="values">The values of <see cref="SettingNames"/>; a setting that is not registered is left out.</param>
    public static InactivityLockout Evaluate(IReadOnlyDictionary<string, object> values)
    {
        if (!values.TryGetValue(JobEnabledSetting, out var jobEnabled) || !Convert.ToBoolean(jobEnabled, CultureInfo.InvariantCulture))
        {
            return InactivityLockout.Off;
        }

        var inactiveDays = 0;

        foreach (var userType in BackofficeUserTypes)
        {
            var mode = values.GetValueOrDefault(ModeName(userType))?.ToString();

            // an empty value of a type takes the one of the default policy, as the Account Lockout module does
            if (!string.Equals(mode, LockMode, StringComparison.OrdinalIgnoreCase)
                || !(TryGetDays(values, userType, out var days) || TryGetDays(values, DefaultPolicy, out days))
                || !AreWarningDaysValid(GetWarningDays(values, userType) ?? GetWarningDays(values, DefaultPolicy), days))
            {
                return InactivityLockout.Off;
            }

            inactiveDays = Math.Max(inactiveDays, days);
        }

        return new InactivityLockout(true, inactiveDays);
    }

    private static bool TryGetDays(IReadOnlyDictionary<string, object> values, string userType, out int days)
    {
        return int.TryParse(values.GetValueOrDefault(DaysUntilLockName(userType))?.ToString(), NumberStyles.Integer, CultureInfo.InvariantCulture, out days) && days > 0;
    }

    private static string GetWarningDays(IReadOnlyDictionary<string, object> values, string userType)
    {
        var value = values.GetValueOrDefault(WarningDaysName(userType))?.ToString();

        return string.IsNullOrWhiteSpace(value) ? null : value;
    }

    // the module does not apply a policy whose warning days are not all positive and smaller than the days until lock
    private static bool AreWarningDaysValid(string warningDays, int daysUntilLock)
    {
        if (warningDays == null || warningDays.Trim().Equals(NoWarnings, StringComparison.OrdinalIgnoreCase))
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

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

    private static readonly string[] BackofficeUserTypes = ["Administrator", "Manager"];

    public static IEnumerable<string> SettingNames =>
        BackofficeUserTypes
            .Append(DefaultPolicy)
            .SelectMany(x => new[] { ModeName(x), DaysUntilLockName(x) })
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

            // an empty number of days of a type takes the one of the default policy, as the Account Lockout module does
            if (!string.Equals(mode, LockMode, StringComparison.OrdinalIgnoreCase)
                || !(TryGetDays(values, userType, out var days) || TryGetDays(values, DefaultPolicy, out days)))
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

    private static string ModeName(string userType) => $"{SettingPrefix}.{userType}.Mode";

    private static string DaysUntilLockName(string userType) => $"{SettingPrefix}.{userType}.DaysUntilLock";
}

public sealed record InactivityLockout(bool Enabled, int InactiveDays)
{
    public static InactivityLockout Off { get; } = new(false, 0);
}

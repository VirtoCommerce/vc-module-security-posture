using System.Collections.Generic;
using VirtoCommerce.Platform.Core.Settings;

namespace VirtoCommerce.SecurityPosture.Core;

public static class ModuleConstants
{
    public const string ModuleId = "VirtoCommerce.SecurityPosture";

    public static class Security
    {
        public static class Permissions
        {
            public const string Access = "security-posture:access";
            public const string Read = "security-posture:read";
            public const string Assess = "security-posture:assess";
            public const string Remediate = "security-posture:remediate";
            public const string Approve = "security-posture:approve";
            public const string AcceptRisk = "security-posture:accept-risk";
            public const string Evidence = "security-posture:evidence";
            public const string Manage = "security-posture:manage";

            public static string[] AllPermissions { get; } =
            [
                Access, Read, Assess, Remediate, Approve, AcceptRisk, Evidence, Manage,
            ];
        }
    }

    public static class Settings
    {
        public static class General
        {
            public const int DefaultChangeWatchMinutes = 10;
            public const int DefaultScoreTarget = 85;
            // about 13 months
            public const int DefaultRetentionDays = 395;

            public static SettingDescriptor Enabled { get; } = new()
            {
                Name = "SecurityPosture.Enabled",
                GroupName = "Security Posture|General",
                ValueType = SettingValueType.Boolean,
                DefaultValue = true,
            };

            public static SettingDescriptor ScheduledAssessment { get; } = new()
            {
                Name = "SecurityPosture.ScheduledAssessment.Enabled",
                GroupName = "Security Posture|General",
                ValueType = SettingValueType.Boolean,
                DefaultValue = true,
            };

            public static SettingDescriptor ScheduledAssessmentCron { get; } = new()
            {
                Name = "SecurityPosture.ScheduledAssessment.Cron",
                GroupName = "Security Posture|General",
                ValueType = SettingValueType.ShortText,
                DefaultValue = "0 3 * * *",
            };

            public static SettingDescriptor ChangeWatchMinutes { get; } = new()
            {
                Name = "SecurityPosture.ChangeWatch.Minutes",
                GroupName = "Security Posture|General",
                ValueType = SettingValueType.PositiveInteger,
                DefaultValue = DefaultChangeWatchMinutes,
            };

            public static SettingDescriptor ScoreTarget { get; } = new()
            {
                Name = "SecurityPosture.ScoreTarget",
                GroupName = "Security Posture|General",
                ValueType = SettingValueType.PositiveInteger,
                DefaultValue = DefaultScoreTarget,
            };

            public static SettingDescriptor RetentionDays { get; } = new()
            {
                Name = "SecurityPosture.RetentionDays",
                GroupName = "Security Posture|General",
                ValueType = SettingValueType.PositiveInteger,
                DefaultValue = DefaultRetentionDays,
            };

            public static IEnumerable<SettingDescriptor> AllGeneralSettings
            {
                get
                {
                    yield return Enabled;
                    yield return ScheduledAssessment;
                    yield return ScheduledAssessmentCron;
                    yield return ChangeWatchMinutes;
                    yield return ScoreTarget;
                    yield return RetentionDays;
                }
            }
        }

        public static class Rules
        {
            public static SettingDescriptor FeedCheckEnabled { get; } = new()
            {
                Name = "SecurityPosture.Rules.FeedCheck.Enabled",
                GroupName = "Security Posture|Rules",
                ValueType = SettingValueType.Boolean,
                DefaultValue = true,
            };

            public static SettingDescriptor FeedCheckCron { get; } = new()
            {
                Name = "SecurityPosture.Rules.FeedCheck.Cron",
                GroupName = "Security Posture|Rules",
                ValueType = SettingValueType.ShortText,
                DefaultValue = "0 * * * *",
            };

            public static IEnumerable<SettingDescriptor> AllRulesSettings
            {
                get
                {
                    yield return FeedCheckEnabled;
                    yield return FeedCheckCron;
                }
            }
        }

        public static class Emulator
        {
            public static SettingDescriptor Enabled { get; } = new()
            {
                Name = "SecurityPosture.Emulator.Enabled",
                GroupName = "Security Posture|Emulator",
                ValueType = SettingValueType.Boolean,
                DefaultValue = false,
            };

            public static SettingDescriptor ActiveScenario { get; } = new()
            {
                Name = "SecurityPosture.Emulator.ActiveScenario",
                GroupName = "Security Posture|Emulator",
                ValueType = SettingValueType.ShortText,
                DefaultValue = "",
            };

            public static IEnumerable<SettingDescriptor> AllEmulatorSettings
            {
                get
                {
                    yield return Enabled;
                    yield return ActiveScenario;
                }
            }
        }

        public static IEnumerable<SettingDescriptor> AllSettings
        {
            get
            {
                foreach (var s in General.AllGeneralSettings)
                {
                    yield return s;
                }

                foreach (var s in Rules.AllRulesSettings)
                {
                    yield return s;
                }

                foreach (var s in Emulator.AllEmulatorSettings)
                {
                    yield return s;
                }
            }
        }
    }
}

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

            /// <summary>Shows screens still being shaped (My findings, owners and due dates, approvers for a while); off by default.</summary>
            public static SettingDescriptor PreviewFeatures { get; } = new()
            {
                Name = "SecurityPosture.PreviewFeatures",
                GroupName = "Security Posture|General",
                ValueType = SettingValueType.Boolean,
                DefaultValue = false,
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
                    yield return PreviewFeatures;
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

        public static class Guard
        {
            public const string GroupName = "Security Posture|Guard";
            // A new installation starts at Observe: the integrator names a break-glass account, the approvers and the
            // trusted clients first, then turns Guarded on (the Guard screen offers it), so setting up isn't blocked.
            public const int DefaultLevel = 0;
            public const int DefaultPermitMinutes = 30;
            public const int DefaultLockdownHours = 24;
            public const int DefaultSignInPerMinute = 10;
            public const int DefaultSecurityApiPerMinute = 60;

            /// <summary>The current guard level (0 Observe, 1 Guarded, 2 Strict, 3 Lockdown); changed through the Guard API only.</summary>
            public static SettingDescriptor Level { get; } = new()
            {
                Name = "SecurityPosture.Guard.Level",
                GroupName = GroupName,
                ValueType = SettingValueType.Integer,
                DefaultValue = DefaultLevel,
            };

            /// <summary>Comma-separated user names that are always let through and may sign in during lockdown.</summary>
            public static SettingDescriptor BreakGlassUsers { get; } = new()
            {
                Name = "SecurityPosture.Guard.BreakGlassUsers",
                GroupName = GroupName,
                ValueType = SettingValueType.ShortText,
                DefaultValue = "",
            };

            /// <summary>Comma-separated OAuth client ids of integrations that are let through below lockdown.</summary>
            public static SettingDescriptor TrustedClients { get; } = new()
            {
                Name = "SecurityPosture.Guard.TrustedClients",
                GroupName = GroupName,
                ValueType = SettingValueType.ShortText,
                DefaultValue = "",
            };

            public static SettingDescriptor PermitMinutes { get; } = new()
            {
                Name = "SecurityPosture.Guard.PermitMinutes",
                GroupName = GroupName,
                ValueType = SettingValueType.PositiveInteger,
                DefaultValue = DefaultPermitMinutes,
            };

            public static SettingDescriptor LockdownHours { get; } = new()
            {
                Name = "SecurityPosture.Guard.LockdownHours",
                GroupName = GroupName,
                ValueType = SettingValueType.PositiveInteger,
                DefaultValue = DefaultLockdownHours,
            };

            /// <summary>Internal: when the current lockdown ends on its own.</summary>
            public static SettingDescriptor LockdownUntil { get; } = new()
            {
                Name = "SecurityPosture.Guard.LockdownUntil",
                GroupName = GroupName,
                ValueType = SettingValueType.DateTime,
            };

            /// <summary>Internal: custom mode is on (changed through the Guard API only).</summary>
            public static SettingDescriptor CustomMode { get; } = new()
            {
                Name = "SecurityPosture.Guard.CustomMode",
                GroupName = GroupName,
                ValueType = SettingValueType.Boolean,
                DefaultValue = false,
            };

            /// <summary>Internal: the action per rule in custom mode, as "RULE-ID=Action" pairs separated by ";" (changed through the Guard API only).</summary>
            public static SettingDescriptor CustomActions { get; } = new()
            {
                Name = "SecurityPosture.Guard.CustomActions",
                GroupName = GroupName,
                ValueType = SettingValueType.LongText,
                DefaultValue = "",
            };

            public static SettingDescriptor SignInPerMinute { get; } = new()
            {
                Name = "SecurityPosture.Guard.SignInPerMinute",
                GroupName = GroupName,
                ValueType = SettingValueType.PositiveInteger,
                DefaultValue = DefaultSignInPerMinute,
            };

            public static SettingDescriptor SecurityApiPerMinute { get; } = new()
            {
                Name = "SecurityPosture.Guard.SecurityApiPerMinute",
                GroupName = GroupName,
                ValueType = SettingValueType.PositiveInteger,
                DefaultValue = DefaultSecurityApiPerMinute,
            };

            public static IEnumerable<SettingDescriptor> AllGuardSettings
            {
                get
                {
                    yield return Level;
                    yield return BreakGlassUsers;
                    yield return TrustedClients;
                    yield return PermitMinutes;
                    yield return LockdownHours;
                    yield return LockdownUntil;
                    yield return CustomMode;
                    yield return CustomActions;
                    yield return SignInPerMinute;
                    yield return SecurityApiPerMinute;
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

                foreach (var s in Guard.AllGuardSettings)
                {
                    yield return s;
                }
            }
        }
    }
}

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

        public static class Guard
        {
            public const string GroupName = "Security Posture|Guard";
            // A new installation starts in Observe: the integrator names the operators and the trusted clients first,
            // then turns Protect on (the Guard screen offers it), so setting up isn't blocked.
            public const string ModeOff = "Off";
            public const string ModeObserve = "Observe";
            public const string ModeProtect = "Protect";
            public const string DefaultMode = ModeObserve;
            public const int DefaultSignInPerMinute = 10;
            public const int DefaultSecurityApiPerMinute = 60;
            public const int MaxAccessHours = 24;
            public const int MaxEmergencyHours = 1;

            /// <summary>The current guard mode (Off, Observe, Protect); changed through the Guard API only.</summary>
            public static SettingDescriptor Mode { get; } = new()
            {
                Name = "SecurityPosture.Guard.Mode",
                GroupName = GroupName,
                ValueType = SettingValueType.ShortText,
                DefaultValue = DefaultMode,
                AllowedValues = [ModeOff, ModeObserve, ModeProtect],
            };

            /// <summary>Comma-separated OAuth client ids of integrations that are let through (and recorded).</summary>
            public static SettingDescriptor TrustedClients { get; } = new()
            {
                Name = "SecurityPosture.Guard.TrustedClients",
                GroupName = GroupName,
                ValueType = SettingValueType.ShortText,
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
                    yield return Mode;
                    yield return TrustedClients;
                    yield return SignInPerMinute;
                    yield return SecurityApiPerMinute;
                }
            }
        }

        public static class Notifications
        {
            public const string GroupName = "Security Posture|Notifications";
            public const string DefaultMinSeverity = "Medium";

            /// <summary>
            /// Server configuration first, then the setting: a database copied from production to staging keeps its settings,
            /// and its emails would then link to production.
            /// </summary>
            public const string BackofficeUrlConfigKey = "SecurityPosture:Notifications:BackofficeUrl";

            /// <summary>The back office's environment ribbon: the emails name and color the environment the same way.</summary>
            public const string EnvironmentBannerNameConfigKey = "VirtoCommerce:PlatformUI:EnvironmentBanner:Name";
            public const string EnvironmentBannerThemeConfigKey = "VirtoCommerce:PlatformUI:EnvironmentBanner:ThemePreset";

            /// <summary>Emails through the Notifications module; without that module nothing is sent.</summary>
            public static SettingDescriptor Enabled { get; } = new()
            {
                Name = "SecurityPosture.Notifications.Enabled",
                GroupName = GroupName,
                ValueType = SettingValueType.Boolean,
                DefaultValue = true,
            };

            /// <summary>Addresses that receive the emails besides the people with the module's roles, comma-separated.</summary>
            public static SettingDescriptor AdditionalRecipients { get; } = new()
            {
                Name = "SecurityPosture.Notifications.AdditionalRecipients",
                GroupName = GroupName,
                ValueType = SettingValueType.ShortText,
                DefaultValue = "",
            };

            /// <summary>The lowest severity of a new finding that is emailed: Critical and High at once, Medium in the daily digest.</summary>
            public static SettingDescriptor MinSeverity { get; } = new()
            {
                Name = "SecurityPosture.Notifications.MinSeverity",
                GroupName = GroupName,
                ValueType = SettingValueType.ShortText,
                DefaultValue = DefaultMinSeverity,
                AllowedValues = ["Critical", "High", "Medium"],
            };

            /// <summary>The daily digest: new Medium findings and, in Protect, the guard's statistics of the day (UTC).</summary>
            public static SettingDescriptor DailyDigestCron { get; } = new()
            {
                Name = "SecurityPosture.Notifications.DailyDigest.Cron",
                GroupName = GroupName,
                ValueType = SettingValueType.ShortText,
                DefaultValue = "0 8 * * *",
            };

            /// <summary>The weekly digest in Observe: what the guard recorded and what Protect would have stopped (UTC).</summary>
            public static SettingDescriptor WeeklyDigestCron { get; } = new()
            {
                Name = "SecurityPosture.Notifications.WeeklyDigest.Cron",
                GroupName = GroupName,
                ValueType = SettingValueType.ShortText,
                DefaultValue = "0 8 * * 1",
            };

            /// <summary>The back office address for the links in the emails, such as https://admin.example.com. Empty: no links.
            /// SecurityPosture:Notifications:BackofficeUrl in the server configuration takes precedence.</summary>
            public static SettingDescriptor BackofficeUrl { get; } = new()
            {
                Name = "SecurityPosture.Notifications.BackofficeUrl",
                GroupName = GroupName,
                ValueType = SettingValueType.ShortText,
                DefaultValue = "",
            };

            public static IEnumerable<SettingDescriptor> AllNotificationSettings
            {
                get
                {
                    yield return Enabled;
                    yield return AdditionalRecipients;
                    yield return MinSeverity;
                    yield return DailyDigestCron;
                    yield return WeeklyDigestCron;
                    yield return BackofficeUrl;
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

                foreach (var s in Notifications.AllNotificationSettings)
                {
                    yield return s;
                }

                foreach (var s in UserProfile.AllUserProfileSettings)
                {
                    yield return s;
                }
            }
        }

        /// <summary>Settings of one person, kept in their platform user profile: the same on every browser and device.</summary>
        public static class UserProfile
        {
            /// <summary>The platform's object type of user profile settings: nameof(UserProfile) of VirtoCommerce.Platform.Web.</summary>
            public const string ObjectType = "UserProfile";

            /// <summary>The person took the tour or said "Not now": What needs you no longer offers it.</summary>
            public static SettingDescriptor TourTaken { get; } = new()
            {
                Name = "SecurityPosture.Tour.Taken",
                GroupName = "Security Posture|User profile",
                ValueType = SettingValueType.Boolean,
                DefaultValue = false,
                IsHidden = true,
            };

            public static IEnumerable<SettingDescriptor> AllUserProfileSettings
            {
                get
                {
                    yield return TourTaken;
                }
            }
        }
    }
}

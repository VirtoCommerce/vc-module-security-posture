using System;
using System.Runtime.CompilerServices;
using System.Threading;
using System.Threading.Tasks;
using Microsoft.AspNetCore.Builder;
using Microsoft.EntityFrameworkCore;
using Microsoft.Extensions.Configuration;
using Microsoft.Extensions.DependencyInjection;
using Microsoft.Extensions.Hosting;
using Microsoft.Extensions.Logging;
using VirtoCommerce.Platform.Core.Events;
using VirtoCommerce.Platform.Core.Jobs;
using VirtoCommerce.Platform.Core.Modularity;
using VirtoCommerce.Platform.Core.Security;
using VirtoCommerce.Platform.Core.Security.Events;
using VirtoCommerce.Platform.Core.Settings;
using VirtoCommerce.Platform.Core.Settings.Events;
using VirtoCommerce.Platform.Data.MySql.Extensions;
using VirtoCommerce.Platform.Data.PostgreSql.Extensions;
using VirtoCommerce.Platform.Data.SqlServer.Extensions;
using VirtoCommerce.SecurityPosture.Core;
using VirtoCommerce.SecurityPosture.Core.Events;
using VirtoCommerce.SecurityPosture.Core.Models;
using VirtoCommerce.SecurityPosture.Core.Services;
using VirtoCommerce.SecurityPosture.Data.Facts;
using VirtoCommerce.SecurityPosture.Data.Guard;
using VirtoCommerce.SecurityPosture.Data.Jobs;
using VirtoCommerce.SecurityPosture.Data.MySql;
using VirtoCommerce.SecurityPosture.Data.Notifications;
using VirtoCommerce.SecurityPosture.Data.PostgreSql;
using VirtoCommerce.SecurityPosture.Data.Repositories;
using VirtoCommerce.SecurityPosture.Data.Services;
using VirtoCommerce.SecurityPosture.Data.Sources;
using VirtoCommerce.SecurityPosture.Data.SqlServer;
using VirtoCommerce.SecurityPosture.Web.Facts;
using VirtoCommerce.SecurityPosture.Web.Guard;

namespace VirtoCommerce.SecurityPosture.Web;

public class Module : IModule, IHasConfiguration, IHasModuleService
{
    private const string StoreModuleId = "VirtoCommerce.Store";
    private const string McpModuleId = "VirtoCommerce.MCP";
    private const string NotificationsModuleId = "VirtoCommerce.Notifications";

    public ManifestModuleInfo ModuleInfo { get; set; }
    public IConfiguration Configuration { get; set; }
    public IModuleService ModuleService { get; set; }

    public void Initialize(IServiceCollection serviceCollection)
    {
        serviceCollection.AddDbContext<SecurityPostureDbContext>(options =>
        {
            var databaseProvider = Configuration.GetValue("DatabaseProvider", "SqlServer");
            var connectionString = Configuration.GetConnectionString(ModuleInfo.Id) ?? Configuration.GetConnectionString("VirtoCommerce");

            switch (databaseProvider)
            {
                case "MySql":
                    options.UseMySqlDatabase(connectionString, typeof(MySqlDataAssemblyMarker), Configuration);
                    break;
                case "PostgreSql":
                    options.UsePostgreSqlDatabase(connectionString, typeof(PostgreSqlDataAssemblyMarker), Configuration);
                    break;
                default:
                    options.UseSqlServerDatabase(connectionString, typeof(SqlServerDataAssemblyMarker), Configuration);
                    break;
            }
        });

        serviceCollection.AddHttpClient();
        serviceCollection.AddSingleton<ISecurityPostureClock, SystemClock>();

        AddFactProviders(serviceCollection);

        serviceCollection.AddSingleton<IEmulatorService, EmulatorService>();
        serviceCollection.AddSingleton<IRuleEvaluator, CelRuleEvaluator>();
        serviceCollection.AddSingleton<IControlRegistry, ControlRegistry>();
        serviceCollection.AddTransient<IFactCollector, FactCollector>();
        serviceCollection.AddTransient<SourceReader>();
        serviceCollection.AddTransient<IProfileService, ProfileService>();
        serviceCollection.AddTransient<IAssessmentService, AssessmentService>();
        serviceCollection.AddTransient<IFindingService, FindingService>();
        serviceCollection.AddTransient<IPostureSummaryService, PostureSummaryService>();
        serviceCollection.AddTransient<IChangeRequestService, ChangeRequestService>();
        serviceCollection.AddTransient<IRiskAcceptanceService, RiskAcceptanceService>();
        serviceCollection.AddTransient<IRuleSourceService, RuleSourceService>();
        serviceCollection.AddTransient<IEvidenceService, EvidenceService>();
        serviceCollection.AddTransient<IUxMetricsService, UxMetricsService>();
        serviceCollection.AddTransient<ISetupStatusService, SetupStatusService>();
        serviceCollection.AddSingleton<PostureChangeHandler>();

        AddSecurityEmails(serviceCollection);

        // Security Guard: rules, decisions and approvals (enforcement is wired separately).
        serviceCollection.AddSingleton<GuardRuleEvaluator>();
        serviceCollection.AddSingleton<IGuardRuleProvider, GuardRuleProvider>();
        serviceCollection.AddTransient<GuardSettingsStore>();
        serviceCollection.AddTransient<IGuardService, GuardService>();
        // enforcement: the API filter, the sign-in/impersonation middleware, rate limits, the after-the-fact detector
        serviceCollection.AddSecurityGuardEnforcement();

        AddRecurringJobs(serviceCollection);

        if (ModuleService.IsInstalled(McpModuleId))
        {
            AddMcp(serviceCollection);
        }
        if (ModuleService.IsInstalled(NotificationsModuleId))
        {
            AddNotifications(serviceCollection);
        }
    }

    // Separate method: the MCP assemblies are touched only when the MCP module is installed.
    [MethodImpl(MethodImplOptions.NoInlining)]
    private static void AddMcp(IServiceCollection serviceCollection) => MCP.McpRegistration.Register(serviceCollection);

    // Separate methods: the Notifications assemblies are touched only when the Notifications module is installed.
    [MethodImpl(MethodImplOptions.NoInlining)]
    private static void AddNotifications(IServiceCollection serviceCollection) => Notifications.NotificationsRegistration.Register(serviceCollection);

    [MethodImpl(MethodImplOptions.NoInlining)]
    private static void RegisterNotificationTemplates(IServiceProvider serviceProvider, string moduleFolder) =>
        Notifications.NotificationsRegistration.RegisterTemplates(serviceProvider, moduleFolder);

    /// <summary>Facts: read only, collected by this module itself.</summary>
    private void AddFactProviders(IServiceCollection serviceCollection)
    {
        serviceCollection.AddTransient<IFactProvider, InstallationFactProvider>();
        serviceCollection.AddTransient<IFactProvider, PlatformReleaseFactProvider>();
        serviceCollection.AddTransient<IFactProvider, ConfigurationFactProvider>();
        serviceCollection.AddTransient<IFactProvider, IdentityFactProvider>();
        serviceCollection.AddTransient<IFactProvider, SessionFactProvider>();
        serviceCollection.AddTransient<IFactProvider, SettingsFactProvider>();
        serviceCollection.AddTransient<IFactProvider, ModuleFactProvider>();
        serviceCollection.AddTransient<PackageFactProvider>();
        serviceCollection.AddTransient<IFactProvider>(sp => sp.GetRequiredService<PackageFactProvider>());
        serviceCollection.AddTransient<IFactProvider, ApiKeyFactProvider>();
        serviceCollection.AddTransient<IFactProvider, SignInFactProvider>();
        serviceCollection.AddTransient<IFactProvider, EndpointFactProvider>();
        serviceCollection.AddTransient<IFactProvider, OAuthFactProvider>();
        serviceCollection.AddTransient<IFactProvider, OAuthAppFactProvider>();
        serviceCollection.AddTransient<IFactProvider, DataFactProvider>();
        if (ModuleService.IsInstalled(StoreModuleId))
        {
            serviceCollection.AddTransient<IFactProvider, StoreFactProvider>();
        }
    }

    /// <summary>Security emails: built here, sent through the Notifications module when it is installed (a no-op without it).</summary>
    private static void AddSecurityEmails(IServiceCollection serviceCollection)
    {
        serviceCollection.AddSingleton<INotificationPeopleDirectory, NotificationPeopleDirectory>();
        serviceCollection.AddTransient<INotificationRecipientService, NotificationRecipientService>();
        serviceCollection.AddTransient<SecurityMailQueries>();
        serviceCollection.AddTransient<SecurityMailEnvironment>();
        serviceCollection.AddTransient<ISecurityNotifier, SecurityNotifier>();
        serviceCollection.AddTransient<ISecurityMailer, NullSecurityMailer>();
        serviceCollection.AddSingleton<SecurityNotificationHandler>();
        serviceCollection.AddSingleton<NotificationPeopleCacheInvalidator>();
    }

    /// <summary>The scheduled assessment, the change watch, the feed check, maintenance and the email digests.</summary>
    private static void AddRecurringJobs(IServiceCollection serviceCollection)
    {
        serviceCollection.AddRecurringJob<ScheduledAssessmentJob, ScheduledAssessmentPayload>(schedule => schedule
            .WithId("SecurityPosture.ScheduledAssessment")
            .FromSettings(ModuleConstants.Settings.General.ScheduledAssessment, ModuleConstants.Settings.General.ScheduledAssessmentCron));
        serviceCollection.AddRecurringJob<ChangeWatchJob, ChangeWatchPayload>(schedule => schedule
            .WithId("SecurityPosture.ChangeWatch")
            .WithCron("* * * * *")); // SecurityPosture.ChangeWatch.Minutes sets the real interval
        serviceCollection.AddRecurringJob<FeedCheckJob, FeedCheckPayload>(schedule => schedule
            .WithId("SecurityPosture.FeedCheck")
            .FromSettings(ModuleConstants.Settings.Rules.FeedCheckEnabled, ModuleConstants.Settings.Rules.FeedCheckCron));
        serviceCollection.AddRecurringJob<MaintenanceJob, MaintenancePayload>(schedule => schedule
            .WithId("SecurityPosture.Maintenance")
            .WithCron("30 2 * * *"));

        serviceCollection.AddRecurringJob<DailyDigestJob, DailyDigestPayload>(schedule => schedule
            .WithId("SecurityPosture.DailyDigest")
            .FromSettings(ModuleConstants.Settings.Notifications.Enabled, ModuleConstants.Settings.Notifications.DailyDigestCron));
        serviceCollection.AddRecurringJob<WeeklyDigestJob, WeeklyDigestPayload>(schedule => schedule
            .WithId("SecurityPosture.WeeklyDigest")
            .FromSettings(ModuleConstants.Settings.Notifications.Enabled, ModuleConstants.Settings.Notifications.WeeklyDigestCron));
    }

    public void PostInitialize(IApplicationBuilder appBuilder)
    {
        var serviceProvider = appBuilder.ApplicationServices;

        var settingsRegistrar = serviceProvider.GetRequiredService<ISettingsRegistrar>();
        settingsRegistrar.RegisterSettings(ModuleConstants.Settings.AllSettings, ModuleInfo.Id);
        settingsRegistrar.RegisterSettingsForType(ModuleConstants.Settings.UserProfile.AllUserProfileSettings, ModuleConstants.Settings.UserProfile.ObjectType);

        var permissionsRegistrar = serviceProvider.GetRequiredService<IPermissionsRegistrar>();
        permissionsRegistrar.RegisterPermissions(ModuleInfo.Id, "Security Posture", ModuleConstants.Security.Permissions.AllPermissions);

        appBuilder.RegisterEventHandler<ObjectSettingChangedEvent, PostureChangeHandler>();
        appBuilder.RegisterEventHandler<UserChangedEvent, PostureChangeHandler>();
        appBuilder.RegisterEventHandler<UserChangedEvent, NotificationPeopleCacheInvalidator>();
        appBuilder.RegisterEventHandler<UserRoleAddedEvent, NotificationPeopleCacheInvalidator>();
        appBuilder.RegisterEventHandler<UserRoleRemovedEvent, NotificationPeopleCacheInvalidator>();
        appBuilder.RegisterEventHandler<AssessmentCompletedEvent, SecurityNotificationHandler>();
        appBuilder.RegisterEventHandler<GuardDecisionEvent, SecurityNotificationHandler>();
        appBuilder.RegisterEventHandler<GuardRequestStateChangedEvent, SecurityNotificationHandler>();
        if (ModuleService.IsInstalled(NotificationsModuleId))
        {
            RegisterNotificationTemplates(serviceProvider, ModuleInfo.FullPhysicalPath);
        }
        appBuilder.UseSecurityGuardEnforcement();

        using (var serviceScope = serviceProvider.CreateScope())
        {
            using var dbContext = serviceScope.ServiceProvider.GetRequiredService<SecurityPostureDbContext>();
            dbContext.Database.Migrate();
        }

        // After start-up: load the built-in pack and assess once per module version, in the background.
        var lifetime = serviceProvider.GetRequiredService<IHostApplicationLifetime>();
        lifetime.ApplicationStarted.Register(() => Task.Run(async () =>
        {
            var logger = serviceProvider.GetRequiredService<ILogger<Module>>();
            try
            {
                using var scope = serviceProvider.CreateScope();
                await scope.ServiceProvider.GetRequiredService<IRuleSourceService>().EnsureBuiltinAsync();
                if (!await scope.ServiceProvider.GetRequiredService<ISettingsManager>().GetValueAsync<bool>(ModuleConstants.Settings.General.Enabled))
                {
                    return;
                }
                await scope.ServiceProvider.GetRequiredService<IAssessmentService>()
                    .RunAsync(AssessmentTriggers.Startup, $"startup:{ModuleInfo.Version}:{DateTime.UtcNow:yyyy-MM-dd}", "Security Posture", CancellationToken.None);
            }
            catch (Exception ex)
            {
                logger.LogError(ex, "Security Posture: start-up assessment failed");
            }
        }));
    }

    public void Uninstall()
    {
        // Nothing to do here
    }
}

using System;
using System.Linq;
using System.Threading;
using System.Threading.Tasks;
using Microsoft.EntityFrameworkCore;
using Microsoft.Extensions.DependencyInjection;
using Microsoft.Extensions.Logging;
using VirtoCommerce.Platform.Core.Common;
using VirtoCommerce.Platform.Core.Events;
using VirtoCommerce.Platform.Core.Jobs;
using VirtoCommerce.Platform.Core.Security;
using VirtoCommerce.Platform.Core.Security.Events;
using VirtoCommerce.Platform.Core.Settings;
using VirtoCommerce.Platform.Core.Settings.Events;
using VirtoCommerce.SecurityPosture.Core;
using VirtoCommerce.SecurityPosture.Core.Models;
using VirtoCommerce.SecurityPosture.Core.Services;
using VirtoCommerce.SecurityPosture.Data.Repositories;

namespace VirtoCommerce.SecurityPosture.Data.Jobs;

public class ScheduledAssessmentPayload { }
public class ChangeWatchPayload { }
public class FeedCheckPayload { }
public class MaintenancePayload { }

/// <summary>Daily assessment of the default profile.</summary>
public class ScheduledAssessmentJob(IAssessmentService assessments, ISettingsManager settings) : IBackgroundJobHandler<ScheduledAssessmentPayload>
{
    public async Task Execute(ScheduledAssessmentPayload payload, IJobExecutionContext context, CancellationToken cancellationToken = default)
    {
        if (!await settings.GetValueAsync<bool>(ModuleConstants.Settings.General.Enabled))
        {
            return;
        }
        await assessments.RunAsync(AssessmentTriggers.Schedule, $"schedule:{DateTime.UtcNow:yyyy-MM-dd}", "Security Posture", cancellationToken);
    }
}

/// <summary>Collects facts every few minutes and assesses only when they changed: catches changes the platform publishes no event for
/// (roles, API keys, OAuth apps, modules, configuration after a deployment).</summary>
public class ChangeWatchJob(
    IFactCollector collector,
    IAssessmentService assessments,
    IEmulatorService emulator,
    SecurityPostureDbContext db,
    ISettingsManager settings,
    ILogger<ChangeWatchJob> logger) : IBackgroundJobHandler<ChangeWatchPayload>
{
    // the job ticks every minute: a tick a few seconds early still counts as due
    private static readonly TimeSpan TickTolerance = TimeSpan.FromSeconds(5);
    private static long _lastRunTicks;

    public async Task Execute(ChangeWatchPayload payload, IJobExecutionContext context, CancellationToken cancellationToken = default)
    {
        if (!await settings.GetValueAsync<bool>(ModuleConstants.Settings.General.Enabled))
        {
            return;
        }
        // the job ticks every minute; the setting decides how often facts are actually compared
        var minutes = Math.Max(1, await settings.GetValueAsync<int>(ModuleConstants.Settings.General.ChangeWatchMinutes));
        var now = DateTime.UtcNow.Ticks;
        if (now - Interlocked.Read(ref _lastRunTicks) < TimeSpan.FromMinutes(minutes).Ticks - TickTolerance.Ticks)
        {
            return;
        }
        Interlocked.Exchange(ref _lastRunTicks, now);
        var scenarioId = await emulator.GetActiveScenarioIdAsync() ?? string.Empty;
        var facts = await collector.CollectAsync(scenarioId, cancellationToken);
        var hash = collector.Hash(facts);
        var last = await db.Assessments.AsNoTracking().Where(x => x.ScenarioId == scenarioId && x.FactsHash != null)
            .OrderByDescending(x => x.CreatedDate).Select(x => x.FactsHash).FirstOrDefaultAsync(cancellationToken);
        if (last == hash)
        {
            return;
        }
        logger.LogInformation("Security Posture: installation facts changed, assessing");
        await assessments.RunAsync(AssessmentTriggers.Change, $"facts:{hash}", "Security Posture", cancellationToken);
    }
}

public class FeedCheckJob(IRuleSourceService sources, ISettingsManager settings) : IBackgroundJobHandler<FeedCheckPayload>
{
    public async Task Execute(FeedCheckPayload payload, IJobExecutionContext context, CancellationToken cancellationToken = default)
    {
        if (!await settings.GetValueAsync<bool>(ModuleConstants.Settings.Rules.FeedCheckEnabled))
        {
            return;
        }
        await sources.CheckAllAsync(cancellationToken);
    }
}

/// <summary>Expires risk acceptances and stale change requests, ends a lockdown whose time is up, expires guard requests; trims history past retention.</summary>
public class MaintenanceJob(IRiskAcceptanceService risks, IGuardService guard, SecurityPostureDbContext db, ISettingsManager settings) : IBackgroundJobHandler<MaintenancePayload>
{
    public async Task Execute(MaintenancePayload payload, IJobExecutionContext context, CancellationToken cancellationToken = default)
    {
        await risks.ExpireDueAsync();
        await guard.ExpireAsync();
        var days = await settings.GetValueAsync<int>(ModuleConstants.Settings.General.RetentionDays);
        var cutoff = DateTime.UtcNow.AddDays(-Math.Max(days, 30));
        await db.Assessments.Where(x => x.CreatedDate < cutoff).ExecuteDeleteAsync(cancellationToken);
        await db.UxEvents.Where(x => x.CreatedDate < cutoff).ExecuteDeleteAsync(cancellationToken);
    }
}

/// <summary>Platform events that can change the posture: assess again (the facts hash makes repeated runs cheap no-ops).</summary>
public class PostureChangeHandler(IServiceScopeFactory scopeFactory, ILogger<PostureChangeHandler> logger)
    : IEventHandler<ObjectSettingChangedEvent>, IEventHandler<UserChangedEvent>
{
    public Task Handle(ObjectSettingChangedEvent message)
    {
        // The module's own settings (emulator, schedules) don't change the posture.
        var relevant = message.ChangedEntries.Any(e => !(e.NewEntry?.Name ?? e.OldEntry?.Name ?? "").StartsWith("SecurityPosture.", StringComparison.OrdinalIgnoreCase));
        return relevant ? StartInBackground() : Task.CompletedTask;
    }

    // Every sign-in updates the user (last login date), so only changes that can move a control count.
    public Task Handle(UserChangedEvent message) =>
        message.ChangedEntries.Any(IsSecurityRelevant) ? StartInBackground() : Task.CompletedTask;

    internal static bool IsSecurityRelevant(GenericChangedEntry<ApplicationUser> entry)
    {
        if (entry.EntryState is EntryState.Added or EntryState.Deleted || entry.OldEntry is null || entry.NewEntry is null)
        {
            return true;
        }
        var (o, n) = (entry.OldEntry, entry.NewEntry);
        return FlagsChanged(o, n) || TextsChanged(o, n) || RolesChanged(o, n);
    }

    private static bool FlagsChanged(ApplicationUser o, ApplicationUser n)
    {
        var adminOrTwoFactor = o.IsAdministrator != n.IsAdministrator || o.TwoFactorEnabled != n.TwoFactorEnabled;
        var lockoutOrExpiry = o.LockoutEnabled != n.LockoutEnabled || o.PasswordExpired != n.PasswordExpired;
        return adminOrTwoFactor || lockoutOrExpiry;
    }

    private static bool TextsChanged(ApplicationUser o, ApplicationUser n)
    {
        var typeOrStatus = !string.Equals(o.UserType, n.UserType, StringComparison.Ordinal)
            || !string.Equals(o.Status, n.Status, StringComparison.Ordinal);
        return typeOrStatus || !string.Equals(o.PasswordHash, n.PasswordHash, StringComparison.Ordinal);
    }

    private static bool RolesChanged(ApplicationUser o, ApplicationUser n)
    {
        if (o.Roles is null || n.Roles is null)
        {
            return false;
        }
        static string Roles(ApplicationUser u) => string.Join(",", u.Roles.Select(r => r.Id).Order(StringComparer.Ordinal));
        return Roles(o) != Roles(n);
    }

    // The platform's event bus waits for handlers, and a user change happens inside a sign-in request: collecting facts
    // and assessing there would slow sign-in down. Run it in the background instead.
    private Task StartInBackground()
    {
        _ = Task.Run(RunAsync);
        return Task.CompletedTask;
    }

    // A job can change a dozen settings in one go; one check covers the burst, and the change watch catches anything later.
    private static readonly TimeSpan Quiet = TimeSpan.FromSeconds(30);
    private static long _lastRunTicks;

    private async Task RunAsync()
    {
        var now = DateTime.UtcNow.Ticks;
        var last = Interlocked.Read(ref _lastRunTicks);
        if (now - last < Quiet.Ticks || Interlocked.CompareExchange(ref _lastRunTicks, now, last) != last)
        {
            return;
        }
        try
        {
            using var scope = scopeFactory.CreateScope();
            if (!await scope.ServiceProvider.GetRequiredService<ISettingsManager>().GetValueAsync<bool>(ModuleConstants.Settings.General.Enabled))
            {
                return;
            }
            var emulator = scope.ServiceProvider.GetRequiredService<IEmulatorService>();
            var collector = scope.ServiceProvider.GetRequiredService<IFactCollector>();
            var assessments = scope.ServiceProvider.GetRequiredService<IAssessmentService>();
            var scenarioId = await emulator.GetActiveScenarioIdAsync() ?? string.Empty;
            var hash = collector.Hash(await collector.CollectAsync(scenarioId, CancellationToken.None));
            await assessments.RunAsync(AssessmentTriggers.Change, $"facts:{hash}", "Security Posture");
        }
        catch (Exception ex)
        {
            logger.LogWarning(ex, "Security Posture: re-assessment after a platform change failed");
        }
    }
}

using System;
using System.Linq;
using System.Threading;
using System.Threading.Tasks;
using Microsoft.Extensions.DependencyInjection;
using Microsoft.Extensions.Logging;
using VirtoCommerce.Platform.Core.Common;
using VirtoCommerce.Platform.Core.Events;
using VirtoCommerce.Platform.Core.Security;
using VirtoCommerce.Platform.Core.Security.Events;
using VirtoCommerce.Platform.Core.Settings;
using VirtoCommerce.Platform.Core.Settings.Events;
using VirtoCommerce.SecurityPosture.Core;
using VirtoCommerce.SecurityPosture.Core.Models;
using VirtoCommerce.SecurityPosture.Core.Services;

namespace VirtoCommerce.SecurityPosture.Data.Jobs;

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

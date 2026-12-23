using System;
using System.Threading;
using System.Threading.Tasks;
using Microsoft.Extensions.DependencyInjection;
using Microsoft.Extensions.Logging;
using VirtoCommerce.Platform.Core.Settings;
using VirtoCommerce.SecurityPosture.Core;
using VirtoCommerce.SecurityPosture.Core.Services;
using VirtoCommerce.SecurityPosture.Data.Guard;

namespace VirtoCommerce.SecurityPosture.Web.Guard;

/// <summary>
/// Reads the mode and the rate limits from the settings, cached for a few seconds: sign-in requests read it every time,
/// and a changed mode is picked up within that time.
/// </summary>
public class GuardEnforcementSettings(IServiceScopeFactory scopeFactory, ISecurityPostureClock clock, ILogger<GuardEnforcementSettings> logger)
    : IGuardEnforcementSettings
{
    public static readonly TimeSpan CacheTime = TimeSpan.FromSeconds(10);

    private readonly SemaphoreSlim _lock = new(1, 1);
    private GuardEnforcementSnapshot _snapshot;
    private DateTime _readAt;

    public async Task<GuardEnforcementSnapshot> GetAsync()
    {
        if (_snapshot is not null && clock.UtcNow - _readAt < CacheTime)
        {
            return _snapshot;
        }
        await _lock.WaitAsync();
        try
        {
            if (_snapshot is null || clock.UtcNow - _readAt >= CacheTime)
            {
                _snapshot = await ReadAsync() ?? _snapshot ?? new GuardEnforcementSnapshot();
                _readAt = clock.UtcNow;
            }
            return _snapshot;
        }
        finally
        {
            _lock.Release();
        }
    }

    private async Task<GuardEnforcementSnapshot> ReadAsync()
    {
        try
        {
            using var scope = scopeFactory.CreateScope();
            var settings = scope.ServiceProvider.GetRequiredService<ISettingsManager>();
            return new GuardEnforcementSnapshot
            {
                Mode = GuardSettingsStore.ParseMode(await settings.GetValueAsync<string>(ModuleConstants.Settings.Guard.Mode)),
                SignInPerMinute = await settings.GetValueAsync<int>(ModuleConstants.Settings.Guard.SignInPerMinute),
                SecurityApiPerMinute = await settings.GetValueAsync<int>(ModuleConstants.Settings.Guard.SecurityApiPerMinute),
            };
        }
        catch (Exception ex)
        {
            // keep the last known values (or the defaults) rather than failing the request
            logger.LogWarning(ex, "Security Guard: reading the guard settings failed");
            return null;
        }
    }
}

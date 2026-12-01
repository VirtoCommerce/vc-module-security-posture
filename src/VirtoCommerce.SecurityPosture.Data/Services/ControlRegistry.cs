using System;
using System.Collections.Generic;
using System.Linq;
using System.Threading;
using System.Threading.Tasks;
using Microsoft.EntityFrameworkCore;
using Microsoft.Extensions.DependencyInjection;
using Microsoft.Extensions.Logging;
using VirtoCommerce.SecurityPosture.Core.Models;
using VirtoCommerce.SecurityPosture.Core.Services;
using VirtoCommerce.SecurityPosture.Data.Repositories;

namespace VirtoCommerce.SecurityPosture.Data.Services;

/// <summary>Active controls of every active pack; cached until a pack changes.</summary>
public class ControlRegistry(IServiceScopeFactory scopeFactory, ILogger<ControlRegistry> logger) : IControlRegistry
{
    private readonly SemaphoreSlim _lock = new(1, 1);
    private IList<Control> _controls;

    public async Task<IList<Control>> GetActiveControlsAsync()
    {
        if (_controls is not null)
        {
            return _controls;
        }
        await _lock.WaitAsync();
        try
        {
            if (_controls is not null)
            {
                return _controls;
            }
            using var scope = scopeFactory.CreateScope();
            var db = scope.ServiceProvider.GetRequiredService<SecurityPostureDbContext>();
            var active = await db.RulePackVersions.AsNoTracking().Where(x => x.State == nameof(RulePackState.Active)).ToListAsync();
            var sources = await db.RuleSources.AsNoTracking().ToDictionaryAsync(x => x.Id, x => x.Priority);
            var controls = new Dictionary<string, (Control Control, int Priority)>(StringComparer.OrdinalIgnoreCase);
            foreach (var version in active)
            {
                try
                {
                    var pack = RulePackParser.Parse(version.Content);
                    var priority = version.SourceId is not null && sources.TryGetValue(version.SourceId, out var p) ? p : 0;
                    foreach (var control in pack.Controls)
                    {
                        control.SourceId = version.SourceId;
                        if (!controls.TryGetValue(control.Id, out var existing) || existing.Priority < priority)
                        {
                            controls[control.Id] = (control, priority);
                        }
                    }
                }
                catch (Exception ex)
                {
                    logger.LogError(ex, "Security Posture: active pack {PackId} {Version} can't be read", version.PackId, version.Version);
                }
            }
            _controls = controls.Values.Select(x => x.Control).OrderBy(x => x.Category).ThenBy(x => x.Id).ToList();
            return _controls;
        }
        finally
        {
            _lock.Release();
        }
    }

    public async Task<Control> GetControlAsync(string controlId)
    {
        var controls = await GetActiveControlsAsync();
        return controls.FirstOrDefault(x => string.Equals(x.Id, controlId, StringComparison.OrdinalIgnoreCase));
    }

    public void Invalidate() => _controls = null;
}

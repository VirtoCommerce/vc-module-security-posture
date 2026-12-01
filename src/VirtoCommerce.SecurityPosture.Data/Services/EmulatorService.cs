using System;
using System.Collections.Concurrent;
using System.Collections.Generic;
using System.Linq;
using System.Text.Json;
using System.Threading.Tasks;
using Microsoft.EntityFrameworkCore;
using Microsoft.Extensions.DependencyInjection;
using VirtoCommerce.Platform.Core.Settings;
using VirtoCommerce.SecurityPosture.Core;
using VirtoCommerce.SecurityPosture.Core.Models;
using VirtoCommerce.SecurityPosture.Core.Services;
using VirtoCommerce.SecurityPosture.Data.Repositories;

namespace VirtoCommerce.SecurityPosture.Data.Services;

/// <summary>Internal emulator: fact overlays that put the module in a known situation, for testing and demos.
/// A scenario changes what the module sees, never the platform's real settings; its findings are kept apart (ScenarioId).</summary>
public class EmulatorService(IServiceScopeFactory scopeFactory, ISettingsManager settingsManager) : IEmulatorService
{
    private static readonly Lazy<IList<EmulatorScenario>> _scenarios = new(Load);
    private static readonly ConcurrentDictionary<string, bool> _fixed = new(StringComparer.OrdinalIgnoreCase);
    private static readonly ConcurrentDictionary<string, bool> _settingUp = new(StringComparer.OrdinalIgnoreCase);

    private static List<EmulatorScenario> Load()
    {
        var json = RuleSourceService.ReadEmbedded("scenarios.json");
        var raw = JsonSerializer.Deserialize<List<JsonElement>>(json);
        return raw.Select(e => new EmulatorScenario
        {
            Id = e.GetProperty("id").GetString(),
            Title = e.GetProperty("title").GetString(),
            Description = e.GetProperty("description").GetString(),
            Persona = e.TryGetProperty("persona", out var p) ? p.GetString() : null,
            Tasks = e.GetProperty("tasks").EnumerateArray().Select(t => t.GetString()).ToList(),
            Baseline = e.TryGetProperty("baseline", out var b) ? (IDictionary<string, object>)FactJson.FromElement(b) : null,
            Facts = (IDictionary<string, object>)FactJson.FromElement(e.GetProperty("facts")),
            Steps = e.GetProperty("steps").EnumerateArray().Select(s => new EmulatorStep
            {
                TaskId = s.GetProperty("taskId").GetString(),
                Title = s.GetProperty("title").GetString(),
                UiPath = s.GetProperty("uiPath").EnumerateArray().Select(x => x.GetString()).ToList(),
                McpPath = s.GetProperty("mcpPath").EnumerateArray().Select(x => x.GetString()).ToList(),
                Prompt = s.TryGetProperty("prompt", out var pr) ? pr.GetString() : null,
            }).ToList(),
        }).ToList();
    }

    public IList<EmulatorScenario> GetScenarios() => _scenarios.Value;

    public EmulatorScenario GetScenario(string id) =>
        _scenarios.Value.FirstOrDefault(s => string.Equals(s.Id, id, StringComparison.OrdinalIgnoreCase));

    public IDictionary<string, object> GetOverlay(string scenarioId)
    {
        var scenario = GetScenario(scenarioId);
        if (scenario is null)
        {
            // An unknown scenario overlays nothing.
            return new Dictionary<string, object>();
        }
        return _settingUp.ContainsKey(scenarioId) && scenario.Baseline is not null ? scenario.Baseline : scenario.Facts;
    }

    public async Task<bool> IsEnabledAsync() =>
        await settingsManager.GetValueAsync<bool>(ModuleConstants.Settings.Emulator.Enabled);

    public async Task<string> GetActiveScenarioIdAsync()
    {
        if (!await IsEnabledAsync())
        {
            return null;
        }
        var id = await settingsManager.GetValueAsync<string>(ModuleConstants.Settings.Emulator.ActiveScenario);
        return string.IsNullOrWhiteSpace(id) || GetScenario(id) is null ? null : id;
    }

    public async Task<Assessment> ActivateAsync(string scenarioId, string userName)
    {
        var scenario = GetScenario(scenarioId) ?? throw new InvalidOperationException($"Scenario {scenarioId} doesn't exist.");
        // The setting is the gate: a scenario replaces real facts on every screen, so production installs keep it off.
        if (!await IsEnabledAsync())
        {
            throw new InvalidOperationException("The Lab emulator is off. An administrator turns on Settings › Security Posture › Emulator › Lab emulator on a test or demo installation.");
        }
        await SetSettingAsync(ModuleConstants.Settings.Emulator.ActiveScenario, scenario.Id);
        await ResetAsync(scenario.Id);
        using var scope = scopeFactory.CreateScope();
        var assessments = scope.ServiceProvider.GetRequiredService<IAssessmentService>();
        if (scenario.Baseline is not null)
        {
            // A regression needs a history: the problem is seen, then fixed (baseline), then it comes back.
            await assessments.RunAsync(AssessmentTriggers.Emulator, null, userName);
            _settingUp[scenario.Id] = true;
            try
            {
                await assessments.RunAsync(AssessmentTriggers.Emulator, null, userName);
            }
            finally
            {
                _settingUp.TryRemove(scenario.Id, out _);
            }
        }
        return await assessments.RunAsync(AssessmentTriggers.Emulator, null, userName);
    }

    public async Task<Assessment> DeactivateAsync(string userName)
    {
        await SetSettingAsync(ModuleConstants.Settings.Emulator.ActiveScenario, string.Empty);
        using var scope = scopeFactory.CreateScope();
        var assessments = scope.ServiceProvider.GetRequiredService<IAssessmentService>();
        var latest = await assessments.SearchAsync(new AssessmentSearchCriteria { ScenarioId = string.Empty, Take = 1 });
        return latest.Results.FirstOrDefault();
    }

    public void MarkFixed(string scenarioId, string controlId, string assetKey) => _fixed[$"{scenarioId}|{controlId}|{assetKey}"] = true;

    public void UnmarkFixed(string scenarioId, string controlId, string assetKey) => _fixed.TryRemove($"{scenarioId}|{controlId}|{assetKey}", out _);

    public bool IsFixed(string scenarioId, string controlId, string assetKey) => _fixed.ContainsKey($"{scenarioId}|{controlId}|{assetKey}");

    /// <summary>Removes everything a scenario produced, so each run of a demo starts from the same state.</summary>
    public async Task ResetAsync(string scenarioId)
    {
        foreach (var key in _fixed.Keys.Where(k => k.StartsWith(scenarioId + "|", StringComparison.OrdinalIgnoreCase)).ToList())
        {
            _fixed.TryRemove(key, out _);
        }
        using var scope = scopeFactory.CreateScope();
        var db = scope.ServiceProvider.GetRequiredService<SecurityPostureDbContext>();
        var findingIds = await db.Findings.Where(x => x.ScenarioId == scenarioId).Select(x => x.Id).ToListAsync();
        await db.FindingEvents.Where(x => findingIds.Contains(x.FindingId)).ExecuteDeleteAsync();
        await db.ChangeRequests.Where(x => findingIds.Contains(x.FindingId)).ExecuteDeleteAsync();
        await db.RiskAcceptances.Where(x => findingIds.Contains(x.FindingId)).ExecuteDeleteAsync();
        await db.Findings.Where(x => x.ScenarioId == scenarioId).ExecuteDeleteAsync();
        await db.Assessments.Where(x => x.ScenarioId == scenarioId).ExecuteDeleteAsync();
    }

    private async Task SetSettingAsync(SettingDescriptor descriptor, object value)
    {
        var setting = await settingsManager.GetObjectSettingAsync(descriptor.Name);
        setting.Value = value;
        await settingsManager.SaveObjectSettingsAsync([setting]);
    }
}

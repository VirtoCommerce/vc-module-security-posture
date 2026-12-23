using System.Collections.Generic;
using System.Threading.Tasks;
using VirtoCommerce.SecurityPosture.Core.Models;

namespace VirtoCommerce.SecurityPosture.Core.Services;

public interface IEmulatorService
{
    IList<EmulatorScenario> GetScenarios();
    EmulatorScenario GetScenario(string id);
    /// <summary>The fact overlay to apply now: the scenario's baseline while it is being set up, then its facts.</summary>
    IDictionary<string, object> GetOverlay(string scenarioId);
    Task<bool> IsEnabledAsync();
    Task<string> GetActiveScenarioIdAsync();
    Task<Assessment> ActivateAsync(string scenarioId, string userName);
    Task<Assessment> DeactivateAsync(string userName);
    /// <summary>In a scenario, an approved fix changes nothing real; the emulator remembers it so the next check passes.</summary>
    void MarkFixed(string scenarioId, string controlId, string assetKey);
    void UnmarkFixed(string scenarioId, string controlId, string assetKey);
    bool IsFixed(string scenarioId, string controlId, string assetKey);
    Task ResetAsync(string scenarioId);
}

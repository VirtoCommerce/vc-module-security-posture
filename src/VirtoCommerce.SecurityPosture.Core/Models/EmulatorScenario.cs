using System.Collections.Generic;

namespace VirtoCommerce.SecurityPosture.Core.Models;

public class EmulatorScenario
{
    public string Id { get; set; }
    public string Title { get; set; }
    public string Description { get; set; }
    public IList<string> Tasks { get; set; } = [];
    public string Persona { get; set; }
    public IDictionary<string, object> Baseline { get; set; }
    public IDictionary<string, object> Facts { get; set; } = new Dictionary<string, object>();
    public IList<EmulatorStep> Steps { get; set; } = [];
}

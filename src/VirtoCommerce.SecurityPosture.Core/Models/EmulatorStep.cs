using System.Collections.Generic;

namespace VirtoCommerce.SecurityPosture.Core.Models;

public class EmulatorStep
{
    public string TaskId { get; set; }
    public string Title { get; set; }
    public IList<string> UiPath { get; set; } = [];
    public IList<string> McpPath { get; set; } = [];
    public string Prompt { get; set; }
}

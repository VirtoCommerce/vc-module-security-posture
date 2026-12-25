using System;
using VirtoCommerce.Platform.Core.Common;

namespace VirtoCommerce.SecurityPosture.Core.Models;

public class UxEvent : Entity
{
    public string SessionId { get; set; }
    public string UserName { get; set; }
    public string Persona { get; set; }
    public string TaskId { get; set; }
    public string Iteration { get; set; }
    public string ScenarioId { get; set; }
    public string Device { get; set; }
    public string Channel { get; set; }
    /// <summary>task-start, click, view, task-end, tool-call, prompt.</summary>
    public string Type { get; set; }
    public string Target { get; set; }
    public DateTime CreatedDate { get; set; }
}

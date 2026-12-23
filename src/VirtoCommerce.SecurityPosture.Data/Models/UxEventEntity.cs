using System;
using System.ComponentModel.DataAnnotations;
using VirtoCommerce.Platform.Core.Common;

namespace VirtoCommerce.SecurityPosture.Data.Models;

public class UxEventEntity : Entity
{
    [StringLength(128)] public string SessionId { get; set; }
    [StringLength(256)] public string UserName { get; set; }
    [StringLength(64)] public string Persona { get; set; }
    [StringLength(32)] public string TaskId { get; set; }
    [StringLength(64)] public string Iteration { get; set; }
    [StringLength(128)] public string ScenarioId { get; set; }
    [StringLength(32)] public string Device { get; set; }
    [StringLength(32)] public string Channel { get; set; }
    [StringLength(32)] public string Type { get; set; }
    [StringLength(512)] public string Target { get; set; }
    public DateTime CreatedDate { get; set; }
}

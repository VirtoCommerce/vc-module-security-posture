using System;
using System.Linq;

namespace VirtoCommerce.SecurityPosture.Core.Models;

/// <summary>One finding in an email: no evidence, no keys, nothing beyond what the findings list shows.</summary>
public class NotificationFinding
{
    public string Id { get; set; }
    public string ControlId { get; set; }
    public string Title { get; set; }
    public string Severity { get; set; }
    public string AssetName { get; set; }
    public bool Regressed { get; set; }
    public bool Exploited { get; set; }
    public DateTime? DueDate { get; set; }

    /// <summary>One line under the title: asset, control, whether it came back or is exploited, the due date.</summary>
    public string Details => string.Join(" · ", new[]
    {
        AssetName,
        ControlId,
        Regressed ? "came back" : null,
        Exploited ? "exploited in the wild" : null,
        DueDate.HasValue ? $"due {SecurityMail.FormatDate(DueDate.Value, withTime: false)}" : null,
    }.Where(x => !string.IsNullOrWhiteSpace(x)));
}

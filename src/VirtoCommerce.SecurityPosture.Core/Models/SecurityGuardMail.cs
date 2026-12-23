using System;

namespace VirtoCommerce.SecurityPosture.Core.Models;

/// <summary>Something the guard did or something waiting for an approver.</summary>
public class SecurityGuardMail : SecurityMail
{
    public string RuleTitle { get; set; }
    public string Summary { get; set; }
    public string Actor { get; set; }
    public string TargetName { get; set; }
    public string RequestNumber { get; set; }
    public string Reason { get; set; }
    /// <summary>Access requests: for how many hours.</summary>
    public int? Hours { get; set; }
    /// <summary>When the request expires or the access ends.</summary>
    public DateTime? ExpiresDate { get; set; }
    /// <summary>More of the same blocked change in the next minutes go to the daily digest only.</summary>
    public int ThrottleMinutes { get; set; }

    public string ExpiresText => ExpiresDate.HasValue ? FormatDate(ExpiresDate.Value) : null;
}

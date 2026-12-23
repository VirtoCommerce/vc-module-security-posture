using System;
using System.Collections.Generic;

namespace VirtoCommerce.SecurityPosture.Core.Models;

/// <summary>The daily digest (Medium findings, Protect statistics) or the weekly one (Observe statistics).</summary>
public class SecurityDigestMail : SecurityMail
{
    public string Mode { get; set; }
    public DateTime FromDate { get; set; }
    public DateTime ToDate { get; set; }
    public IList<NotificationFinding> Findings { get; set; } = [];
    public SecurityGuardStatistics Guard { get; set; }

    public string PeriodText => $"{FormatDate(FromDate)} – {FormatDate(ToDate)}";
}

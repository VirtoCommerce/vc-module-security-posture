using System.Collections.Generic;

namespace VirtoCommerce.SecurityPosture.Core.Models;

/// <summary>New and regressed Critical and High findings of one assessment.</summary>
public class SecurityFindingsMail : SecurityMail
{
    public int Score { get; set; }
    public int ScoreTarget { get; set; }
    public int Critical { get; set; }
    public int High { get; set; }
    public IList<NotificationFinding> Findings { get; set; } = [];
}

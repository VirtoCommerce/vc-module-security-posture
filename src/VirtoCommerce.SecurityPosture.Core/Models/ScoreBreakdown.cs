using System;

namespace VirtoCommerce.SecurityPosture.Core.Models;

/// <summary>
/// How the score of the latest assessment is made: points of the passing checks out of the points of all evaluated checks
/// (Critical 10, High 5, Medium 2, Low 1), and how many score points the failing checks hold back.
/// </summary>
public class ScoreBreakdown
{
    public int PointsEarned { get; set; }
    public int PointsPossible { get; set; }

    /// <summary>Score points (0–100) that checks with an accepted risk hold back: accepting closes the finding, the check still fails.</summary>
    public int HeldByAcceptedRisks { get; set; }

    /// <summary>Findings in the RiskAccepted state of the checks counted in <see cref="HeldByAcceptedRisks"/>.</summary>
    public int AcceptedRisks { get; set; }

    /// <summary>Failing checks whose every unresolved finding is an accepted risk.</summary>
    public int AcceptedChecks { get; set; }

    /// <summary>When the first approved risk acceptance of those findings ends; the finding opens again then.</summary>
    public DateTime? NextAcceptanceExpiry { get; set; }

    /// <summary>Score points (0–100) that the other failing checks hold back: open findings and false positives.</summary>
    public int HeldByOther { get; set; }
}

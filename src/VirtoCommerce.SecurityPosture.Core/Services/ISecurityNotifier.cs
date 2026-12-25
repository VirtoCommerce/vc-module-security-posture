using System;
using System.Threading.Tasks;
using VirtoCommerce.SecurityPosture.Core.Models;

namespace VirtoCommerce.SecurityPosture.Core.Services;

/// <summary>Builds the module's emails from findings and guard events.</summary>
public interface ISecurityNotifier
{
    Task NotifyAssessmentAsync(Assessment assessment);

    Task NotifyGuardDecisionAsync(GuardEvent guardEvent);

    Task NotifyGuardRequestAsync(GuardRequest request);

    Task<int> SendDailyDigestAsync(DateTime now);

    Task<int> SendWeeklyDigestAsync(DateTime now);

    /// <summary>A sample findings email to everyone who receives the findings emails.</summary>
    Task<int> SendTestAsync();
}

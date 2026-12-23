using System.Collections.Generic;

namespace VirtoCommerce.SecurityPosture.Core.Models;

public class GuardStatus
{
    public GuardMode Mode { get; set; }
    /// <summary>Permanent operators, from the configuration (SecurityPosture:Guard:Operators): they make risky changes in Protect at any time.</summary>
    public IList<string> Operators { get; set; } = [];
    public IList<string> TrustedClients { get; set; } = [];
    /// <summary>Temporary operators: access running now.</summary>
    public IList<GuardAccess> ActiveAccess { get; set; } = [];
    public IList<GuardRule> Rules { get; set; } = [];
    public int PendingRequests { get; set; }
    /// <summary>Of the pending requests, those the signed-in user made: they can't decide them, only wait or withdraw.</summary>
    public int PendingMine { get; set; }
    /// <summary>Counts of the last 7 days by action (Notify, RequireApproval, Block).</summary>
    public IDictionary<string, int> LastWeek { get; set; } = new Dictionary<string, int>();
    /// <summary>Leaving Protect, waiting for a second person.</summary>
    public GuardRequest PendingModeRequest { get; set; }
    /// <summary>Guard events of the last 7 days per rule.</summary>
    public IList<GuardRuleCount> LastWeekByRule { get; set; } = [];
    /// <summary>Outside Protect: changes of the last 7 days that Protect would have stopped (people who aren't operators).</summary>
    public int WouldStopLastWeek { get; set; }
    /// <summary>Who made those changes, most first: the people to make operators before turning Protect on.</summary>
    public IList<GuardActorCount> WouldStopBy { get; set; } = [];
}

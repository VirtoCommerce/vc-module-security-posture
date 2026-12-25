using System.Collections.Generic;

namespace VirtoCommerce.SecurityPosture.Core.Models;

/// <summary>What the guard saw in the digest's period. In Observe nothing is stopped: WouldStop counts what Protect would have stopped.</summary>
public class SecurityGuardStatistics
{
    public int Watched { get; set; }
    public int Blocked { get; set; }
    public int WouldStop { get; set; }
    public int AllowedForOperators { get; set; }
    public int AllowedByAccess { get; set; }
    public int AllowedByEmergencyAccess { get; set; }
    public int AllowedForTrustedClients { get; set; }
    public IList<NotificationCount> TopRules { get; set; } = [];
    public IList<NotificationCount> TopActors { get; set; } = [];

    public bool IsEmpty => Watched == 0;
}

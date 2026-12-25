using System.Collections.Generic;

namespace VirtoCommerce.SecurityPosture.Core.Models;

/// <summary>One risky operation as the guard sees it, before it runs.</summary>
public class GuardContext
{
    public string Operation { get; set; }
    /// <summary>User name of the person (or agent) doing it; null for anonymous requests.</summary>
    public string Actor { get; set; }
    /// <summary>OAuth client id of the request, when known (integrations are allow-listed by it).</summary>
    public string Client { get; set; }
    public string IpAddress { get; set; }
    /// <summary>The object changed: user name, role name, key id, client id, module id, setting name.</summary>
    public string TargetKey { get; set; }
    public string TargetName { get; set; }
    public IDictionary<string, object> Old { get; set; } = new Dictionary<string, object>();
    public IDictionary<string, object> New { get; set; } = new Dictionary<string, object>();
    /// <summary>What happens, in a sentence an approver understands: "Make elena.novak an Administrator".</summary>
    public string Summary { get; set; }
    /// <summary>True when the operation already happened (detected after the fact, e.g. from a platform event).</summary>
    public bool AfterTheFact { get; set; }
}

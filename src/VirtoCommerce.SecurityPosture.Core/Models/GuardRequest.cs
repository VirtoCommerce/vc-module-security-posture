using System;
using System.Collections.Generic;
using VirtoCommerce.Platform.Core.Common;

namespace VirtoCommerce.SecurityPosture.Core.Models;

/// <summary>
/// Something waiting for a second person (access, leaving Protect, new operators), or access itself: an approved access
/// request lets its operators make the changes of its groups until it expires.
/// </summary>
public class GuardRequest : AuditableEntity
{
    public string Number { get; set; }
    public string Kind { get; set; }
    public string Operation { get; set; }
    public string RuleId { get; set; }
    public string RuleTitle { get; set; }
    public string Summary { get; set; }
    public string TargetKey { get; set; }
    public string TargetName { get; set; }
    public string RequestedBy { get; set; }
    public string Client { get; set; }
    public GuardRequestState State { get; set; }
    public string DecidedBy { get; set; }
    public DateTime? DecidedDate { get; set; }
    public string Comment { get; set; }
    /// <summary>Approved access: it ends then. Pending: the request expires then.</summary>
    public DateTime? ExpiresDate { get; set; }
    public DateTime? UsedDate { get; set; }
    /// <summary>For mode requests: the mode asked for.</summary>
    public GuardMode? Mode { get; set; }
    public IDictionary<string, object> Old { get; set; }
    public IDictionary<string, object> New { get; set; }
}

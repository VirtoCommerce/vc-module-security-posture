using System;
using System.Collections.Generic;

namespace VirtoCommerce.SecurityPosture.Core.Models;

/// <summary>Access of operators to every risky change, until it ends.</summary>
public class GuardAccess
{
    public string Id { get; set; }
    public string Number { get; set; }
    public IList<string> Users { get; set; } = [];
    public int Hours { get; set; }
    public GuardRequestState State { get; set; }
    public bool Emergency { get; set; }
    public string RequestedBy { get; set; }
    /// <summary>Who gave or approved it; the operator themself for emergency access.</summary>
    public string GivenBy { get; set; }
    public DateTime? GivenDate { get; set; }
    public DateTime? Until { get; set; }
    public string Reason { get; set; }
}

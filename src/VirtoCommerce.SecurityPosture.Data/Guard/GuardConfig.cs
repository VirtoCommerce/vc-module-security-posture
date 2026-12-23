using System;
using System.Collections.Generic;
using System.Linq;
using VirtoCommerce.SecurityPosture.Core.Models;

namespace VirtoCommerce.SecurityPosture.Data.Guard;

/// <summary>The guard settings as the guard reads them.</summary>
public class GuardConfig
{
    public GuardMode Mode { get; set; } = GuardMode.Observe;
    public IList<string> Operators { get; set; } = [];
    public IList<string> TrustedClients { get; set; } = [];

    public bool IsOperator(string userName) =>
        !string.IsNullOrEmpty(userName) && Operators.Contains(userName, StringComparer.OrdinalIgnoreCase);

    public bool IsTrustedClient(string clientId) =>
        !string.IsNullOrEmpty(clientId) && TrustedClients.Contains(clientId, StringComparer.OrdinalIgnoreCase);
}

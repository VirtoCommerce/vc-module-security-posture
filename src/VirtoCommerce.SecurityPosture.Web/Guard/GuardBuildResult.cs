using System.Collections.Generic;
using VirtoCommerce.SecurityPosture.Core.Models;

namespace VirtoCommerce.SecurityPosture.Web.Guard;

/// <summary>The contexts to evaluate for one request, or a refusal that needs no evaluation.</summary>
public class GuardBuildResult
{
    public IList<GuardContext> Contexts { get; set; } = [];

    /// <summary>Set when the request is refused outright (the guard's own settings through the settings API).</summary>
    public string Refusal { get; set; }
}

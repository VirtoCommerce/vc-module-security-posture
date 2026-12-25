using System;
using System.Collections.Generic;
using VirtoCommerce.SecurityPosture.Core.Models;

namespace VirtoCommerce.SecurityPosture.Data.Sources;

public class SourceContent
{
    public IList<(string Name, string Content)> Packs { get; } = new List<(string, string)>();
    public IList<Advisory> Advisories { get; } = new List<Advisory>();
    public ISet<string> ExploitedCves { get; } = new HashSet<string>(StringComparer.OrdinalIgnoreCase);
}

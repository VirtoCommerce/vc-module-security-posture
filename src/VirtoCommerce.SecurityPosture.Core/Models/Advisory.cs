using System;
using System.Collections.Generic;
using VirtoCommerce.Platform.Core.Common;

namespace VirtoCommerce.SecurityPosture.Core.Models;

public class Advisory : Entity
{
    /// <summary>The advisory id people know (GHSA-…, CVE-…); stored rows add package and range after "|".</summary>
    public static string DisplayId(string id) => id?.Split('|')[0];

    public string SourceId { get; set; }
    public string Summary { get; set; }
    public string Details { get; set; }
    public Severity Severity { get; set; }
    public string PackageName { get; set; }
    public string Introduced { get; set; }
    public string Fixed { get; set; }
    /// <summary>
    /// Computed, not stored: where an open range (no fixed release) of a Virto advisory ends. A VCSA has one range per
    /// release line, so a line without a fix ends where the same advisory's next line starts.
    /// </summary>
    public string LineEnd { get; set; }
    public IList<string> Aliases { get; set; } = [];
    public bool Exploited { get; set; }
    public DateTime? PublishedDate { get; set; }
    public string Url { get; set; }
}

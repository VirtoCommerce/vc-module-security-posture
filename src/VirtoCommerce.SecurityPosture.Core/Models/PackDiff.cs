using System.Collections.Generic;

namespace VirtoCommerce.SecurityPosture.Core.Models;

public class PackDiff
{
    public IList<string> Added { get; set; } = [];
    public IList<string> Changed { get; set; } = [];
    /// <summary>Per changed control, what differs: "VC-SES-001: title". A list, since the platform camel-cases dictionary keys.</summary>
    public IList<string> ChangeNotes { get; set; } = [];
    public IList<string> Removed { get; set; } = [];
    /// <summary>VC- controls in an organization pack: they never run, the built-in ones keep running instead.</summary>
    public IList<string> Ignored { get; set; } = [];
    public int FindingsToOpen { get; set; }
    public int FindingsToClose { get; set; }
    public int ScoreBefore { get; set; }
    public int ScoreAfter { get; set; }
    public string PreviousVersion { get; set; }
}

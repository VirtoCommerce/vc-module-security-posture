using System;

namespace VirtoCommerce.SecurityPosture.Core.Models;

public class EvidenceRequest
{
    public string Framework { get; set; }
    public DateTime? From { get; set; }
    public DateTime? To { get; set; }
}

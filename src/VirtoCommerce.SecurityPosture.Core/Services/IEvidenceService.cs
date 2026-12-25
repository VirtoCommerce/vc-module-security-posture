using System;
using System.Collections.Generic;
using System.Threading.Tasks;
using VirtoCommerce.SecurityPosture.Core.Models;

namespace VirtoCommerce.SecurityPosture.Core.Services;

public interface IEvidenceService
{
    Task<EvidencePack> CreateAsync(string framework, DateTime from, DateTime to, string actor);
    Task<IList<EvidencePack>> GetPacksAsync();
    Task<EvidencePack> GetAsync(string id);
    string Export(EvidencePack pack, string format);
}

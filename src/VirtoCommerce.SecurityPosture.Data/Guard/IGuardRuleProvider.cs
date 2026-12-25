using System.Collections.Generic;
using System.Threading.Tasks;
using VirtoCommerce.SecurityPosture.Core.Models;

namespace VirtoCommerce.SecurityPosture.Data.Guard;

public interface IGuardRuleProvider
{
    /// <summary>The active guard rules, ordered by id: the built-in pack plus the `guards:` of active rule packs.</summary>
    Task<IList<GuardRule>> GetRulesAsync();
}

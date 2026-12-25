using System.Threading.Tasks;
using VirtoCommerce.SecurityPosture.Core.Models;

namespace VirtoCommerce.SecurityPosture.Core.Services;

/// <summary>The setup stages of the home: roles and the signed-in user's approval right.</summary>
public interface ISetupStatusService
{
    Task<SecurityRoleCounts> GetRoleCountsAsync();
}

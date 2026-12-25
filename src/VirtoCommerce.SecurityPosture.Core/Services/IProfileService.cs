using System.Threading.Tasks;
using VirtoCommerce.SecurityPosture.Core.Models;

namespace VirtoCommerce.SecurityPosture.Core.Services;

public interface IProfileService
{
    Task<Profile> GetDefaultAsync();
    Task<Profile> SaveAsync(Profile profile);
}

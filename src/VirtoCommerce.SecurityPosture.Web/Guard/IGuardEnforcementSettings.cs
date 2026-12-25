using System.Threading.Tasks;

namespace VirtoCommerce.SecurityPosture.Web.Guard;

public interface IGuardEnforcementSettings
{
    Task<GuardEnforcementSnapshot> GetAsync();
}

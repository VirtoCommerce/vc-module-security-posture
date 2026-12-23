using System.Collections.Generic;
using System.Threading.Tasks;
using VirtoCommerce.SecurityPosture.Core.Models;

namespace VirtoCommerce.SecurityPosture.Core.Services;

public interface IControlRegistry
{
    Task<IList<Control>> GetActiveControlsAsync();
    Task<Control> GetControlAsync(string controlId);
    void Invalidate();
}

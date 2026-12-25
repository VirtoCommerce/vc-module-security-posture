using System.Collections.Generic;
using System.Threading;
using System.Threading.Tasks;
using VirtoCommerce.SecurityPosture.Core.Services;

namespace VirtoCommerce.SecurityPosture.Data.Facts;

/// <summary>Sign-in activity of the last 7 days.</summary>
public class SignInFactProvider : IFactProvider
{
    public string Area => "signIns";

    // Stable 14 (platform 3.1007) keeps no sign-in log: the sign-in controls report that they couldn't check.
    public Task<object> CollectAsync(CancellationToken cancellationToken) =>
        Task.FromResult<object>(new Dictionary<string, object> { ["available"] = false });
}

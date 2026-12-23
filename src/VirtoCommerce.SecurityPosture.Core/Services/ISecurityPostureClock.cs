using System;

namespace VirtoCommerce.SecurityPosture.Core.Services;

public interface ISecurityPostureClock
{
    DateTime UtcNow { get; }
}

using System;

namespace VirtoCommerce.SecurityPosture.Core.Services;

public class SystemClock : ISecurityPostureClock
{
    public DateTime UtcNow => DateTime.UtcNow;
}

using System;

namespace VirtoCommerce.SecurityPosture.Data.Facts;

/// <summary>A Stable release: its number and the platform version it ships (the latest hotfix build).</summary>
public sealed record StableRelease(int Number, Version Platform);

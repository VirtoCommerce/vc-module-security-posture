namespace VirtoCommerce.SecurityPosture.Data.Services;

/// <summary>One of Virto's signed feeds as a system source: where its address comes from, and its place in the order.</summary>
internal sealed record VirtoFeedSpec(string Id, string Name, string ConfiguredUrl, string DefaultUrl, string RetiredUrl, int Priority);

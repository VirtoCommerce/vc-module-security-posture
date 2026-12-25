namespace VirtoCommerce.SecurityPosture.Web.Guard;

/// <summary>Who calls a guarded endpoint.</summary>
public record GuardCaller(string Actor, string Client, string IpAddress);

using System.Linq;
using System.Security.Claims;
using Microsoft.AspNetCore.Http;
using VirtoCommerce.Platform.Core;
using VirtoCommerce.Platform.Core.Security;

namespace VirtoCommerce.SecurityPosture.Data.Guard.Enforcement;

/// <summary>Who does a guarded operation, through which OAuth client and from where.</summary>
public static class GuardRequestInfo
{
    /// <summary>HttpContext.Items key: the guard filter has already evaluated the user change of this request.</summary>
    public const string CheckedItemKey = "SecurityGuard.Checked";

    private static readonly string[] ClientClaimTypes = ["client_id", "oi_clt_id", "azp"];

    /// <summary>
    /// The user name of the caller. During impersonation it is the operator (the person really acting), not the
    /// impersonated user.
    /// </summary>
    public static string GetActor(ClaimsPrincipal user)
    {
        if (user?.Identity?.IsAuthenticated != true)
        {
            return null;
        }
        var operatorName = user.FindFirst(PlatformConstants.Security.Claims.OperatorUserName)?.Value;
        if (!string.IsNullOrEmpty(operatorName))
        {
            return operatorName;
        }
        return user.Identity.Name ?? user.GetUserName();
    }

    public static string GetClient(ClaimsPrincipal user) =>
        user is null ? null : ClientClaimTypes.Select(t => user.FindFirst(t)?.Value).FirstOrDefault(v => !string.IsNullOrEmpty(v));

    public static string GetIpAddress(HttpContext httpContext) => httpContext?.Connection.RemoteIpAddress?.ToString();

    public static void MarkChecked(HttpContext httpContext)
    {
        if (httpContext is not null)
        {
            httpContext.Items[CheckedItemKey] = true;
        }
    }

    public static bool IsChecked(HttpContext httpContext) =>
        httpContext is not null && httpContext.Items.TryGetValue(CheckedItemKey, out var value) && value is true;
}

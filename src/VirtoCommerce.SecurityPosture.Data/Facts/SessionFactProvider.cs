using System.Collections.Generic;
using System.Threading;
using System.Threading.Tasks;
using Microsoft.AspNetCore.Authentication.Cookies;
using Microsoft.AspNetCore.Identity;
using Microsoft.Extensions.Options;
using VirtoCommerce.Platform.Core.Security;
using VirtoCommerce.SecurityPosture.Core.Services;

namespace VirtoCommerce.SecurityPosture.Data.Facts;

/// <summary>Back-office session and token lifetimes.</summary>
/// <remarks>
/// Stable 14 (platform 3.1007) has no Authorization:CookieExpireTimeSpan option: the back-office cookie lifetime is the one
/// the Identity application cookie actually got, and persistent token validation doesn't exist yet.
/// </remarks>
public class SessionFactProvider(IOptions<AuthorizationOptions> authorization, IOptionsMonitor<CookieAuthenticationOptions> cookies) : IFactProvider
{
    public string Area => "sessions";

    public Task<object> CollectAsync(CancellationToken cancellationToken)
    {
        var o = authorization.Value;
        var cookie = cookies.Get(IdentityConstants.ApplicationScheme);
        return Task.FromResult<object>(new Dictionary<string, object>
        {
            ["cookieIdleMinutes"] = (long)cookie.ExpireTimeSpan.TotalMinutes,
            ["slidingExpiration"] = cookie.SlidingExpiration,
            ["accessTokenMinutes"] = (long)o.AccessTokenLifeTime.TotalMinutes,
            ["refreshTokenDays"] = (long)o.RefreshTokenLifeTime.TotalDays,
            ["persistentTokenValidation"] = false,
        });
    }
}

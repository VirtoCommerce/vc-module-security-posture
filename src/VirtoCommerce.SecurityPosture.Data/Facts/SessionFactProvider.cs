using System.Collections.Generic;
using System.Threading;
using System.Threading.Tasks;
using Microsoft.Extensions.Options;
using VirtoCommerce.Platform.Core.Security;
using VirtoCommerce.SecurityPosture.Core.Services;

namespace VirtoCommerce.SecurityPosture.Data.Facts;

/// <summary>Back-office session and token lifetimes.</summary>
public class SessionFactProvider(IOptions<AuthorizationOptions> authorization) : IFactProvider
{
    public string Area => "sessions";

    public Task<object> CollectAsync(CancellationToken cancellationToken)
    {
        var o = authorization.Value;
        return Task.FromResult<object>(new Dictionary<string, object>
        {
            ["cookieIdleMinutes"] = (long)o.CookieExpireTimeSpan.TotalMinutes,
            ["slidingExpiration"] = o.CookieSlidingExpiration,
            ["accessTokenMinutes"] = (long)o.AccessTokenLifeTime.TotalMinutes,
            ["refreshTokenDays"] = (long)o.RefreshTokenLifeTime.TotalDays,
            ["persistentTokenValidation"] = o.EnablePersistentStorageTokenValidation,
        });
    }
}

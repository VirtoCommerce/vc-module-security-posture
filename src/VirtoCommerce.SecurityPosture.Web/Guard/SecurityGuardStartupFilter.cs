using System;
using Microsoft.AspNetCore.Builder;
using Microsoft.AspNetCore.Hosting;

namespace VirtoCommerce.SecurityPosture.Web.Guard;

/// <summary>Puts <see cref="SecurityGuardMiddleware"/> at the very start of the request pipeline.</summary>
public class SecurityGuardStartupFilter : IStartupFilter
{
    public Action<IApplicationBuilder> Configure(Action<IApplicationBuilder> next)
    {
        return app =>
        {
            app.UseMiddleware<SecurityGuardMiddleware>();
            next(app);
        };
    }
}

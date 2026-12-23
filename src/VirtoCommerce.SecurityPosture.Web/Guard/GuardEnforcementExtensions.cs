using Microsoft.AspNetCore.Builder;
using Microsoft.AspNetCore.Hosting;
using Microsoft.AspNetCore.Mvc;
using Microsoft.Extensions.DependencyInjection;
using Microsoft.Extensions.DependencyInjection.Extensions;
using VirtoCommerce.Platform.Core.Events;
using VirtoCommerce.Platform.Core.Security.Events;
using VirtoCommerce.SecurityPosture.Data.Guard.Enforcement;

namespace VirtoCommerce.SecurityPosture.Web.Guard;

public static class GuardEnforcementExtensions
{
    /// <summary>
    /// The guard's enforcement: the global MVC filter over the platform's security, module and settings endpoints, the
    /// sign-in/impersonation middleware at the start of the pipeline, the rate limiter and the after-the-fact detector of
    /// user changes. Needs <see cref="Core.Services.IGuardService"/> and <see cref="Core.Services.ISecurityPostureClock"/>.
    /// </summary>
    public static IServiceCollection AddSecurityGuardEnforcement(this IServiceCollection services)
    {
        services.AddHttpContextAccessor();
        services.TryAddScoped<IGuardStateLoader, PlatformGuardStateLoader>();
        services.TryAddScoped<GuardContextBuilder>();
        services.TryAddSingleton<IGuardEnforcementSettings, GuardEnforcementSettings>();
        services.TryAddSingleton<GuardRateLimiter>();
        services.TryAddSingleton<GuardUserChangeDetector>();
        // the gate runs on every action of every module and only matches the route; the check is created for guarded endpoints only
        services.TryAddSingleton<SecurityGuardGate>();
        services.TryAddScoped<SecurityGuardFilter>();
        services.Configure<MvcOptions>(options => options.Filters.AddService<SecurityGuardGate>());
        services.AddTransient<IStartupFilter, SecurityGuardStartupFilter>();
        return services;
    }

    /// <summary>Subscribes the after-the-fact detector to the platform's user events (PostInitialize).</summary>
    public static IApplicationBuilder UseSecurityGuardEnforcement(this IApplicationBuilder appBuilder)
    {
        appBuilder.RegisterEventHandler<UserChangingEvent, GuardUserChangeDetector>();
        return appBuilder;
    }
}

using System;
using System.Threading.Tasks;
using Microsoft.Extensions.DependencyInjection;
using Microsoft.Extensions.Logging;
using VirtoCommerce.Platform.Core.Events;
using VirtoCommerce.SecurityPosture.Core.Events;
using VirtoCommerce.SecurityPosture.Core.Services;

namespace VirtoCommerce.SecurityPosture.Data.Notifications;

/// <summary>
/// Emails for assessments and guard events. The platform's event bus waits for handlers, and a guard decision happens
/// inside the request it stops: the emails are built in the background, and a failure never reaches that request.
/// </summary>
public class SecurityNotificationHandler(IServiceScopeFactory scopeFactory, ILogger<SecurityNotificationHandler> logger)
    : IEventHandler<AssessmentCompletedEvent>, IEventHandler<GuardDecisionEvent>, IEventHandler<GuardRequestStateChangedEvent>
{
    public Task Handle(AssessmentCompletedEvent message) =>
        InBackground(n => n.NotifyAssessmentAsync(message.Assessment));

    public Task Handle(GuardDecisionEvent message) =>
        InBackground(n => n.NotifyGuardDecisionAsync(message.GuardEvent));

    public Task Handle(GuardRequestStateChangedEvent message) =>
        InBackground(n => n.NotifyGuardRequestAsync(message.Request));

    private Task InBackground(Func<ISecurityNotifier, Task> send)
    {
        _ = Task.Run(async () =>
        {
            try
            {
                using var scope = scopeFactory.CreateScope();
                await send(scope.ServiceProvider.GetRequiredService<ISecurityNotifier>());
            }
            catch (Exception ex)
            {
                logger.LogError(ex, "Security Posture: a security email could not be prepared");
            }
        });
        return Task.CompletedTask;
    }
}

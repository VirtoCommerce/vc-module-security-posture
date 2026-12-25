using System;
using System.Collections.Generic;
using System.Threading;
using System.Threading.Tasks;
using Hangfire;
using Microsoft.Extensions.DependencyInjection;
using VirtoCommerce.Platform.Core.Settings;
using VirtoCommerce.Platform.Hangfire;

namespace VirtoCommerce.SecurityPosture.Data.Compat;

// Stable 14 (platform 3.1007) has no IBackgroundJobHandler API: the module's jobs keep its shape and run on Hangfire
// through the platform's IRecurringJobService, the way modules schedule jobs on that platform.

/// <summary>A job the module runs on a schedule. The payload carries nothing; the shape matches newer platforms.</summary>
public interface IBackgroundJobHandler<in TPayload> where TPayload : class
{
    Task Execute(TPayload payload, IJobExecutionContext context, CancellationToken cancellationToken = default);
}

/// <summary>What a running job knows about itself.</summary>
public interface IJobExecutionContext
{
    string JobId { get; }
}

internal sealed class JobExecutionContext(string jobId) : IJobExecutionContext
{
    public string JobId { get; } = jobId;
}

/// <summary>When a job runs: a fixed cron, or an on/off setting with a cron setting.</summary>
public sealed class RecurringJobSchedule
{
    public string Id { get; private set; }
    public string Cron { get; private set; }
    public SettingDescriptor EnabledSetting { get; private set; }
    public SettingDescriptor CronSetting { get; private set; }

    public RecurringJobSchedule WithId(string id)
    {
        Id = id;
        return this;
    }

    public RecurringJobSchedule WithCron(string cron)
    {
        Cron = cron;
        return this;
    }

    public RecurringJobSchedule FromSettings(SettingDescriptor enabled, SettingDescriptor cron)
    {
        EnabledSetting = enabled;
        CronSetting = cron;
        return this;
    }
}

/// <summary>The Hangfire entry point of one job: Hangfire activates it from the platform's container.</summary>
public sealed class RecurringJobRunner<TJob, TPayload>(TJob job)
    where TJob : IBackgroundJobHandler<TPayload>
    where TPayload : class, new()
{
    [DisableConcurrentExecution(10 * 60)]
    [AutomaticRetry(Attempts = 0, OnAttemptsExceeded = AttemptsExceededAction.Delete)]
    public Task Run(string jobId, IJobCancellationToken cancellationToken) =>
        job.Execute(new TPayload(), new JobExecutionContext(jobId), cancellationToken?.ShutdownToken ?? CancellationToken.None);
}

internal sealed class RecurringJobRegistrations
{
    public List<Action<IServiceProvider>> Schedule { get; } = [];
}

public static class RecurringJobExtensions
{
    public static IServiceCollection AddRecurringJob<TJob, TPayload>(this IServiceCollection services, Action<RecurringJobSchedule> configure)
        where TJob : class, IBackgroundJobHandler<TPayload>
        where TPayload : class, new()
    {
        var schedule = new RecurringJobSchedule();
        configure(schedule);
        if (string.IsNullOrEmpty(schedule.Id))
        {
            throw new ArgumentException("A recurring job needs an id.", nameof(configure));
        }

        services.AddTransient<TJob>();
        services.AddTransient<RecurringJobRunner<TJob, TPayload>>();
        Registrations(services).Schedule.Add(provider =>
        {
            var id = schedule.Id;
            if (schedule.EnabledSetting is not null && schedule.CronSetting is not null)
            {
                provider.GetRequiredService<IRecurringJobService>().WatchJobSetting<RecurringJobRunner<TJob, TPayload>>(
                    schedule.EnabledSetting, schedule.CronSetting, x => x.Run(id, JobCancellationToken.Null), id, TimeZoneInfo.Utc, "default");
            }
            else
            {
                RecurringJob.AddOrUpdate<RecurringJobRunner<TJob, TPayload>>(id, x => x.Run(id, JobCancellationToken.Null), schedule.Cron,
                    new RecurringJobOptions { TimeZone = TimeZoneInfo.Utc });
            }
        });
        return services;
    }

    /// <summary>Schedules the jobs added with <see cref="AddRecurringJob{TJob,TPayload}"/>; call it in PostInitialize.</summary>
    public static void ScheduleRecurringJobs(this IServiceProvider provider)
    {
        foreach (var schedule in provider.GetRequiredService<RecurringJobRegistrations>().Schedule)
        {
            schedule(provider);
        }
    }

    private static RecurringJobRegistrations Registrations(IServiceCollection services)
    {
        foreach (var descriptor in services)
        {
            if (descriptor.ServiceType == typeof(RecurringJobRegistrations) && descriptor.ImplementationInstance is RecurringJobRegistrations existing)
            {
                return existing;
            }
        }
        var registrations = new RecurringJobRegistrations();
        services.AddSingleton(registrations);
        return registrations;
    }
}

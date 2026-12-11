using System;
using System.Collections.Generic;
using System.Linq;
using System.Threading.Tasks;
using Microsoft.EntityFrameworkCore;
using VirtoCommerce.Platform.Core.Common;
using VirtoCommerce.Platform.Core.Events;
using VirtoCommerce.SecurityPosture.Core.Events;
using VirtoCommerce.SecurityPosture.Core.Models;
using VirtoCommerce.SecurityPosture.Core.Services;
using VirtoCommerce.SecurityPosture.Data.Models;
using VirtoCommerce.SecurityPosture.Data.Repositories;

namespace VirtoCommerce.SecurityPosture.Data.Services;

public class RiskAcceptanceService(SecurityPostureDbContext db, IEventPublisher eventPublisher, ISecurityPostureClock clock) : IRiskAcceptanceService
{
    public const int MaxDays = 90;

    public async Task<RiskAcceptance> RequestAsync(RiskAcceptanceRequest request, string requester)
    {
        var finding = await db.Findings.FirstOrDefaultAsync(x => x.Id == request.FindingId) ?? throw new InvalidOperationException("Finding not found.");
        if (string.IsNullOrWhiteSpace(request.Reason))
        {
            throw new InvalidOperationException("Give a reason for accepting the risk.");
        }
        var now = clock.UtcNow;
        if (request.ExpiresDate <= now || request.ExpiresDate > now.AddDays(MaxDays))
        {
            throw new InvalidOperationException($"Choose an end date within the next {MaxDays} days.");
        }
        var existing = await db.RiskAcceptances.AnyAsync(x => x.FindingId == request.FindingId && (x.State == nameof(RiskAcceptanceState.Pending) || x.State == nameof(RiskAcceptanceState.Approved)));
        if (existing)
        {
            throw new InvalidOperationException("This finding already has a pending or approved risk acceptance.");
        }
        var model = new RiskAcceptance
        {
            Id = Guid.NewGuid().ToString("N"), FindingId = finding.Id, ControlId = finding.ControlId, FindingTitle = finding.Title,
            Severity = (Severity)finding.Severity, Reason = request.Reason, CompensatingControl = request.CompensatingControl,
            ExpiresDate = request.ExpiresDate, State = RiskAcceptanceState.Pending, RequestedBy = requester, CreatedBy = requester, CreatedDate = now,
        };
        db.RiskAcceptances.Add(new RiskAcceptanceEntity().FromModel(model));
        AddEvent(finding.Id, "RiskAcceptanceRequested", finding.State, finding.State, requester, $"Until {request.ExpiresDate:yyyy-MM-dd}: {request.Reason}");
        await db.SaveChangesAsync();
        return model;
    }

    public async Task<RiskAcceptance> GetAsync(string id) =>
        (await db.RiskAcceptances.AsNoTracking().FirstOrDefaultAsync(x => x.Id == id))?.ToModel();

    public async Task<RiskAcceptance> ApproveAsync(string id, string approver, string comment)
    {
        var entity = await db.RiskAcceptances.FirstOrDefaultAsync(x => x.Id == id) ?? throw new InvalidOperationException("Risk acceptance not found.");
        if (entity.State != nameof(RiskAcceptanceState.Pending))
        {
            throw new InvalidOperationException("Only a pending risk acceptance can be approved.");
        }
        if (string.Equals(entity.RequestedBy, approver, StringComparison.OrdinalIgnoreCase))
        {
            throw new InvalidOperationException("You requested this; another person must approve it.");
        }
        entity.State = nameof(RiskAcceptanceState.Approved);
        entity.ApprovedBy = approver;
        entity.DecidedDate = clock.UtcNow;
        var finding = await db.Findings.FirstAsync(x => x.Id == entity.FindingId);
        var from = finding.State;
        finding.State = nameof(FindingState.RiskAccepted);
        AddEvent(finding.Id, "RiskAccepted", from, finding.State, approver, $"Accepted until {entity.ExpiresDate:yyyy-MM-dd}." + (string.IsNullOrEmpty(comment) ? "" : " " + comment));
        await db.SaveChangesAsync();
        await eventPublisher.Publish(new FindingStateChangedEvent(finding.ToModel(new Finding()), Enum.Parse<FindingState>(from)));
        return entity.ToModel();
    }

    public async Task<RiskAcceptance> RejectAsync(string id, string approver, string comment)
    {
        var entity = await db.RiskAcceptances.FirstOrDefaultAsync(x => x.Id == id) ?? throw new InvalidOperationException("Risk acceptance not found.");
        if (entity.State != nameof(RiskAcceptanceState.Pending))
        {
            throw new InvalidOperationException("Only a pending risk acceptance can be rejected.");
        }
        entity.State = nameof(RiskAcceptanceState.Rejected);
        entity.ApprovedBy = approver;
        entity.DecidedDate = clock.UtcNow;
        AddEvent(entity.FindingId, "RiskAcceptanceRejected", null, null, approver, comment);
        await db.SaveChangesAsync();
        return entity.ToModel();
    }

    public async Task<RiskAcceptance> RevokeAsync(string id, string actor)
    {
        var entity = await db.RiskAcceptances.FirstOrDefaultAsync(x => x.Id == id) ?? throw new InvalidOperationException("Risk acceptance not found.");
        if (entity.State is not (nameof(RiskAcceptanceState.Approved) or nameof(RiskAcceptanceState.Pending)))
        {
            throw new InvalidOperationException("Only a pending or approved risk acceptance can be revoked.");
        }
        entity.State = nameof(RiskAcceptanceState.Revoked);
        await ReopenAsync(entity, actor, "Risk acceptance revoked.");
        await db.SaveChangesAsync();
        return entity.ToModel();
    }

    public async Task<GenericSearchResult<RiskAcceptance>> SearchAsync(RiskAcceptanceSearchCriteria criteria)
    {
        var query = db.RiskAcceptances.AsNoTracking();
        if (criteria.States is { Count: > 0 })
        {
            var states = criteria.States.Select(s => s.ToString()).ToList();
            query = query.Where(x => states.Contains(x.State));
        }
        if (!string.IsNullOrEmpty(criteria.FindingId))
        {
            query = query.Where(x => x.FindingId == criteria.FindingId);
        }
        if (criteria.ExpiringInDays.HasValue)
        {
            var until = clock.UtcNow.AddDays(criteria.ExpiringInDays.Value);
            query = query.Where(x => x.State == nameof(RiskAcceptanceState.Approved) && x.ExpiresDate < until);
        }
        var total = await query.CountAsync();
        var items = await query.OrderBy(x => x.State == nameof(RiskAcceptanceState.Pending) ? 0 : 1).ThenBy(x => x.ExpiresDate)
            .Skip(criteria.Skip).Take(criteria.Take).ToListAsync();
        return new GenericSearchResult<RiskAcceptance> { TotalCount = total, Results = items.Select(x => x.ToModel()).ToList() };
    }

    public async Task<int> ExpireDueAsync()
    {
        var now = clock.UtcNow;
        var due = await db.RiskAcceptances.Where(x => x.State == nameof(RiskAcceptanceState.Approved) && x.ExpiresDate <= now).ToListAsync();
        foreach (var entity in due)
        {
            entity.State = nameof(RiskAcceptanceState.Expired);
            await ReopenAsync(entity, "Security Posture", $"Risk acceptance expired on {entity.ExpiresDate:yyyy-MM-dd}.");
        }
        var stalePending = await db.ChangeRequests.Where(x => x.State == nameof(ChangeState.PendingApproval) && x.CreatedDate < now.AddDays(-7)).ToListAsync();
        foreach (var change in stalePending)
        {
            change.State = nameof(ChangeState.Expired);
        }
        await db.SaveChangesAsync();
        return due.Count;
    }

    private async Task ReopenAsync(RiskAcceptanceEntity entity, string actor, string comment)
    {
        var finding = await db.Findings.FirstOrDefaultAsync(x => x.Id == entity.FindingId);
        if (finding?.State == nameof(FindingState.RiskAccepted))
        {
            finding.State = nameof(FindingState.Open);
            AddEvent(finding.Id, "Reopened", nameof(FindingState.RiskAccepted), nameof(FindingState.Open), actor, comment);
        }
    }

    private void AddEvent(string findingId, string type, string from, string to, string actor, string comment)
    {
        db.FindingEvents.Add(new FindingEventEntity
        {
            Id = Guid.NewGuid().ToString("N"), FindingId = findingId, Type = type, FromState = from, ToState = to, Actor = actor,
            ActorType = actor == "Security Posture" ? nameof(ActorType.System) : nameof(ActorType.User), Comment = comment, CreatedDate = clock.UtcNow,
        });
    }
}

public class ProfileService(SecurityPostureDbContext db, ISecurityPostureClock clock) : IProfileService
{
    public async Task<Profile> GetDefaultAsync()
    {
        var entity = await db.Profiles.AsNoTracking().FirstOrDefaultAsync(x => x.IsDefault);
        if (entity is not null)
        {
            return entity.ToModel();
        }
        var profile = new Profile { Id = "vc-recommended", Name = "VC Recommended", IsDefault = true, CreatedDate = clock.UtcNow, CreatedBy = "Security Posture" };
        await SaveAsync(profile);
        return profile;
    }

    public async Task<Profile> SaveAsync(Profile profile)
    {
        var entity = await db.Profiles.FirstOrDefaultAsync(x => x.Id == profile.Id);
        if (entity is null)
        {
            entity = new ProfileEntity { Id = profile.Id ?? Guid.NewGuid().ToString("N"), CreatedDate = clock.UtcNow, CreatedBy = profile.CreatedBy };
            db.Profiles.Add(entity);
        }
        entity.Name = profile.Name;
        entity.IsDefault = profile.IsDefault;
        entity.OverridesJson = Json.Write(profile.Overrides);
        entity.SlaJson = Json.Write(profile.SlaDays);
        entity.ModifiedDate = clock.UtcNow;
        await db.SaveChangesAsync();
        return entity.ToModel();
    }
}

public class UxMetricsService(SecurityPostureDbContext db) : IUxMetricsService
{
    /// <summary>How many events one call records at most.</summary>
    private const int MaxEventsPerBatch = 200;

    /// <summary>Longest event target kept; a longer one is cut.</summary>
    private const int MaxTargetLength = 500;

    private static readonly Dictionary<string, (int Desktop, int Phone)> _budgets = new()
    {
        ["T1"] = (1, 2), ["T2"] = (4, 5), ["T3"] = (3, 4), ["T4"] = (3, 3), ["T5"] = (4, 5),
        ["T6"] = (3, 4), ["T7"] = (4, 5), ["T8"] = (3, 4), ["T9"] = (5, 6), ["T10"] = (2, 3),
    };

    public async Task RecordAsync(IList<UxEvent> events)
    {
        foreach (var e in events.Take(MaxEventsPerBatch))
        {
            db.UxEvents.Add(new UxEventEntity
            {
                Id = Guid.NewGuid().ToString("N"), SessionId = e.SessionId, UserName = e.UserName, Persona = e.Persona, TaskId = e.TaskId,
                Iteration = e.Iteration, ScenarioId = e.ScenarioId, Device = e.Device, Channel = e.Channel ?? "ui", Type = e.Type,
                Target = e.Target?.Length > MaxTargetLength ? e.Target[..MaxTargetLength] : e.Target, CreatedDate = e.CreatedDate == default ? DateTime.UtcNow : e.CreatedDate,
            });
        }
        await db.SaveChangesAsync();
    }

    /// <summary>Per task, iteration, device and channel: clicks (or tool calls) and seconds between task-start and task-end.</summary>
    public async Task<IList<TaskMetric>> GetTaskMetricsAsync()
    {
        var events = await db.UxEvents.AsNoTracking().Where(x => x.TaskId != null).OrderBy(x => x.CreatedDate).ToListAsync();
        var runs = new List<(string Task, string Iteration, string Device, string Channel, int Clicks, double Seconds)>();
        foreach (var session in events.GroupBy(e => (e.SessionId, e.TaskId)))
        {
            var start = session.FirstOrDefault(e => e.Type == "task-start");
            var end = session.LastOrDefault(e => e.Type == "task-end");
            if (start is null || end is null)
            {
                continue;
            }
            var clicks = session.Count(e => e.Type is "click" or "tool-call" or "prompt" && e.CreatedDate >= start.CreatedDate && e.CreatedDate <= end.CreatedDate);
            runs.Add((session.Key.TaskId, start.Iteration, start.Device, start.Channel, clicks, (end.CreatedDate - start.CreatedDate).TotalSeconds));
        }
        return runs.GroupBy(r => (r.Task, r.Iteration, r.Device, r.Channel))
            .Select(g => new TaskMetric
            {
                TaskId = g.Key.Task, Iteration = g.Key.Iteration, Device = g.Key.Device, Channel = g.Key.Channel, Runs = g.Count(),
                AverageClicks = Math.Round(g.Average(r => r.Clicks), 1), AverageSeconds = Math.Round(g.Average(r => r.Seconds), 1),
                Budget = GetBudget(g.Key.Task, g.Key.Device),
            })
            .OrderBy(m => m.TaskId.Length).ThenBy(m => m.TaskId).ThenBy(m => m.Iteration).ToList();
    }

    private static int GetBudget(string taskId, string device)
    {
        if (!_budgets.TryGetValue(taskId, out var budget))
        {
            return 0;
        }
        return device == "phone" ? budget.Phone : budget.Desktop;
    }

    public async Task ResetAsync(string iteration)
    {
        var items = await db.UxEvents.Where(x => iteration == null || x.Iteration == iteration).ToListAsync();
        db.UxEvents.RemoveRange(items);
        await db.SaveChangesAsync();
    }
}

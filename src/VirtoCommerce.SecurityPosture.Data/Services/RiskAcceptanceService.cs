using System;
using System.Collections.Frozen;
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

    /// <summary>How many other findings of the same check one request may add.</summary>
    public const int MaxFindingsPerRequest = 99;

    /// <summary>The states of a finding a risk can be accepted for: open ones.</summary>
    private static readonly FrozenSet<string> _acceptableStates = new[]
    {
        nameof(FindingState.Open), nameof(FindingState.InProgress), nameof(FindingState.Regressed),
    }.ToFrozenSet();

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
        var findings = await GetFindingsToAcceptAsync(finding, request.AlsoFindingIds);
        var ids = findings.Select(x => x.Id).ToList();
        var existing = await db.RiskAcceptances.AnyAsync(x => ids.Contains(x.FindingId) && (x.State == nameof(RiskAcceptanceState.Pending) || x.State == nameof(RiskAcceptanceState.Approved)));
        if (existing)
        {
            throw new InvalidOperationException(ids.Count == 1
                ? "This finding already has a pending or approved risk acceptance."
                : "One of these findings already has a pending or approved risk acceptance.");
        }
        RiskAcceptance first = null;
        foreach (var item in findings)
        {
            var model = new RiskAcceptance
            {
                Id = Guid.NewGuid().ToString("N"), FindingId = item.Id, ControlId = item.ControlId, FindingTitle = item.Title,
                Severity = (Severity)item.Severity, Reason = request.Reason, CompensatingControl = request.CompensatingControl,
                ExpiresDate = request.ExpiresDate, State = RiskAcceptanceState.Pending, RequestedBy = requester, CreatedBy = requester, CreatedDate = now,
            };
            first ??= model;
            db.RiskAcceptances.Add(new RiskAcceptanceEntity().FromModel(model));
            AddEvent(item.Id, "RiskAcceptanceRequested", item.State, item.State, requester, $"Until {request.ExpiresDate:yyyy-MM-dd}: {request.Reason}");
        }
        await db.SaveChangesAsync();
        return first;
    }

    /// <summary>The finding first, then the other findings of the same control that are still open; anything else is refused.</summary>
    private async Task<List<FindingEntity>> GetFindingsToAcceptAsync(FindingEntity finding, IList<string> alsoIds)
    {
        var others = (alsoIds ?? []).Where(id => !string.IsNullOrEmpty(id) && id != finding.Id).Distinct().ToList();
        if (others.Count == 0)
        {
            return [finding];
        }
        if (others.Count > MaxFindingsPerRequest)
        {
            throw new InvalidOperationException($"Accept the risk for at most {MaxFindingsPerRequest + 1} findings at once.");
        }
        var found = await db.Findings.Where(x => others.Contains(x.Id)).ToListAsync();
        if (found.Count != others.Count)
        {
            throw new InvalidOperationException("Finding not found.");
        }
        if (found.Any(x => !string.Equals(x.ControlId, finding.ControlId, StringComparison.OrdinalIgnoreCase)))
        {
            throw new InvalidOperationException("Accept the risk together only for findings of the same check.");
        }
        if (found.Any(x => !_acceptableStates.Contains(x.State)))
        {
            throw new InvalidOperationException("Only open findings can get a risk acceptance.");
        }
        return [finding, .. found.OrderBy(x => x.Title, StringComparer.OrdinalIgnoreCase)];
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

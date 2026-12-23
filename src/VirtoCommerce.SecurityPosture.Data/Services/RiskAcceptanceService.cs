using System;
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

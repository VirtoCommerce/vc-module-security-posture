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

public class FindingService(
    SecurityPostureDbContext db,
    IControlRegistry controlRegistry,
    IEmulatorService emulator,
    IProfileService profileService,
    IEventPublisher eventPublisher,
    ISecurityPostureClock clock) : IFindingService
{
    private static readonly string[] _openStates =
    [
        nameof(FindingState.Open), nameof(FindingState.InProgress), nameof(FindingState.FixProposed),
        nameof(FindingState.Fixed), nameof(FindingState.Regressed),
    ];

    /// <summary>The states from which a finding can be marked false positive.</summary>
    private static readonly FrozenSet<FindingState> _falsePositiveStates = new[]
    {
        FindingState.Open, FindingState.InProgress, FindingState.Regressed, FindingState.FixProposed, FindingState.Fixed,
    }.ToFrozenSet();

    /// <summary>Longest control id a finding stores.</summary>
    private const int MaxControlIdLength = 128;

    public async Task<GenericSearchResult<Finding>> SearchAsync(FindingSearchCriteria criteria)
    {
        var scenarioId = criteria.ScenarioId ?? await emulator.GetActiveScenarioIdAsync() ?? string.Empty;
        var query = db.Findings.AsNoTracking().Where(x => x.ScenarioId == scenarioId);
        query = ApplyStateFilters(query, criteria);
        query = ApplyAttributeFilters(query, criteria);
        if (criteria.PastDue == true)
        {
            var now = clock.UtcNow;
            query = query.Where(x => _openStates.Contains(x.State) && x.DueDate < now);
        }
        query = ApplyKeyword(query, criteria.Keyword);

        var total = await query.CountAsync();
        var entities = await ApplySort(query, criteria.Sort).Skip(criteria.Skip).Take(criteria.Take).ToListAsync();
        return new GenericSearchResult<Finding> { TotalCount = total, Results = entities.Select(e => e.ToModel(new Finding())).ToList() };
    }

    private static IQueryable<FindingEntity> ApplyStateFilters(IQueryable<FindingEntity> query, FindingSearchCriteria criteria)
    {
        if (criteria.OnlyOpen == true)
        {
            query = query.Where(x => _openStates.Contains(x.State));
        }
        if (criteria.States is { Count: > 0 })
        {
            var states = criteria.States.Select(s => s.ToString()).ToList();
            query = query.Where(x => states.Contains(x.State));
        }
        if (criteria.Severities is { Count: > 0 })
        {
            var severities = criteria.Severities.Select(s => (int)s).ToList();
            query = query.Where(x => severities.Contains(x.Severity));
        }
        return query;
    }

    private static IQueryable<FindingEntity> ApplyAttributeFilters(IQueryable<FindingEntity> query, FindingSearchCriteria criteria)
    {
        if (criteria.Categories is { Count: > 0 })
        {
            query = query.Where(x => criteria.Categories.Contains(x.Category));
        }
        if (!string.IsNullOrEmpty(criteria.ControlId))
        {
            query = query.Where(x => x.ControlId == criteria.ControlId);
        }
        if (!string.IsNullOrEmpty(criteria.OwnerId))
        {
            query = query.Where(x => x.OwnerId == criteria.OwnerId);
        }
        if (!string.IsNullOrEmpty(criteria.AssetType))
        {
            query = query.Where(x => x.AssetType == criteria.AssetType);
        }
        if (!string.IsNullOrEmpty(criteria.Framework))
        {
            query = query.Where(x => x.FrameworksJson.Contains(criteria.Framework));
        }
        return query;
    }

    private static IQueryable<FindingEntity> ApplyKeyword(IQueryable<FindingEntity> query, string keyword)
    {
        if (string.IsNullOrEmpty(keyword))
        {
            return query;
        }
        var k = keyword.ToLower();
        // EF Core translates ToLower() to SQL; the StringComparison overloads of Contains don't translate.
#pragma warning disable CA1862
        return query.Where(x => x.Title.ToLower().Contains(k) || x.ControlId.ToLower().Contains(k) || x.AssetName.ToLower().Contains(k));
#pragma warning restore CA1862
    }

    /// <summary>Most urgent first by default: open before closed, regressed and critical first, then due date.</summary>
    private static IQueryable<FindingEntity> ApplySort(IQueryable<FindingEntity> query, string sort) => sort switch
    {
        "lastSeenDate:desc" => query.OrderByDescending(x => x.LastSeenDate),
        "dueDate" => query.OrderBy(x => x.DueDate),
        _ => query
            .OrderBy(x => x.State == nameof(FindingState.Resolved) || x.State == nameof(FindingState.FalsePositive) || x.State == nameof(FindingState.RiskAccepted))
            .ThenByDescending(x => x.State == nameof(FindingState.Regressed))
            .ThenByDescending(x => x.Severity)
            .ThenBy(x => x.DueDate),
    };

    public async Task<FindingDetails> GetDetailsAsync(string id)
    {
        var entity = await db.Findings.AsNoTracking().FirstOrDefaultAsync(x => x.Id == id);
        if (entity is null)
        {
            return null;
        }
        var finding = entity.ToModel(new Finding());
        var control = await controlRegistry.GetControlAsync(finding.ControlId);
        var events = await db.FindingEvents.AsNoTracking().Where(x => x.FindingId == id).OrderByDescending(x => x.CreatedDate).ToListAsync();
        var changes = await db.ChangeRequests.AsNoTracking().Where(x => x.FindingId == id).OrderByDescending(x => x.CreatedDate).ToListAsync();
        var risks = await db.RiskAcceptances.AsNoTracking().Where(x => x.FindingId == id).OrderByDescending(x => x.CreatedDate).ToListAsync();
        var advisories = finding.AdvisoryIds.Count == 0 ? [] : await db.Advisories.AsNoTracking().Where(x => finding.AdvisoryIds.Contains(x.Id)).ToListAsync();
        var profile = await profileService.GetDefaultAsync();
        return new FindingDetails
        {
            Finding = finding,
            Control = control,
            Events = events.Select(e => e.ToModel()).ToList(),
            Changes = changes.Select(c => c.ToModel()).ToList(),
            RiskAcceptances = risks.Select(r => r.ToModel()).ToList(),
            // one entry per advisory, under the id people know; the stored rows are per affected range
            Advisories = advisories.Select(a => a.ToModel()).Select(a => { a.Id = Advisory.DisplayId(a.Id); return a; }).DistinctBy(a => a.Id).ToList(),
            Points = control is null ? ScoreCalculator.Points(finding.Severity) : ScoreCalculator.Points(ScoreCalculator.EffectiveSeverity(control, profile)),
            CanAutoFix = CanAutoFix(finding, control),
        };
    }

    private static bool CanAutoFix(Finding finding, Control control)
    {
        if (finding.State is not (FindingState.Open or FindingState.InProgress or FindingState.Regressed) || IsImported(finding.Fingerprint))
        {
            return false;
        }
        return control?.Remediation?.GetKind() == RemediationKind.Automatic && control.Remediation.Action is not null;
    }

    /// <summary>How long a false positive holds before the check's verdict counts again and the finding reopens.</summary>
    public const int FalsePositiveReviewDays = 180;

    internal const string ImportedFingerprintPrefix = "import|";
    internal const string ImportedControlPrefix = "IMPORTED:";

    internal static bool IsImported(string fingerprint) =>
        fingerprint?.StartsWith(ImportedFingerprintPrefix, StringComparison.OrdinalIgnoreCase) == true;

    public async Task<Finding> AssignAsync(string id, AssignRequest request, string actor, ActorType actorType, string client = null)
    {
        var entity = await db.Findings.FirstOrDefaultAsync(x => x.Id == id) ?? throw new InvalidOperationException("Finding not found.");
        var from = Enum.Parse<FindingState>(entity.State);
        entity.OwnerId = request.OwnerId;
        entity.OwnerName = request.OwnerName ?? request.OwnerId;
        if (request.DueDate.HasValue)
        {
            entity.DueDate = request.DueDate;
        }
        if (from is FindingState.Open or FindingState.Regressed)
        {
            entity.State = nameof(FindingState.InProgress);
        }
        entity.ModifiedBy = actor;
        entity.ModifiedDate = clock.UtcNow;
        db.FindingEvents.Add(new FindingEventEntity
        {
            Id = Guid.NewGuid().ToString("N"), FindingId = id, Type = "Assigned", FromState = from.ToString(), ToState = entity.State,
            Actor = actor, ActorType = actorType.ToString(), Client = client,
            Comment = $"Owner: {entity.OwnerName}" + (request.DueDate.HasValue ? $", due {request.DueDate:yyyy-MM-dd}" : "") + (string.IsNullOrEmpty(request.Comment) ? "" : $". {request.Comment}"),
            CreatedDate = clock.UtcNow,
        });
        await db.SaveChangesAsync();
        var model = entity.ToModel(new Finding());
        await eventPublisher.Publish(new FindingStateChangedEvent(model, from));
        return model;
    }

    /// <summary>
    /// An approver's decision (the API and the UI require the approve permission). It is not forever: the due date becomes the
    /// review date, and an assessment after it reopens the finding when the check still fails.
    /// </summary>
    public async Task<Finding> MarkFalsePositiveAsync(string id, string comment, string actor)
    {
        var entity = await db.Findings.FirstOrDefaultAsync(x => x.Id == id) ?? throw new InvalidOperationException("Finding not found.");
        var state = Enum.Parse<FindingState>(entity.State);
        if (!_falsePositiveStates.Contains(state))
        {
            throw new InvalidOperationException($"The finding is {state}; only an open finding can be marked false positive.");
        }
        var reviewDate = clock.UtcNow.AddDays(FalsePositiveReviewDays);
        var note = $"Review by {reviewDate:yyyy-MM-dd}." + (string.IsNullOrEmpty(comment) ? "" : " " + comment);
        return await SetStateAsync(entity, FindingState.FalsePositive, "MarkedFalsePositive", note, actor, reviewDate);
    }

    public async Task<Finding> ReopenAsync(string id, string comment, string actor)
    {
        var entity = await db.Findings.FirstOrDefaultAsync(x => x.Id == id) ?? throw new InvalidOperationException("Finding not found.");
        var state = Enum.Parse<FindingState>(entity.State);
        DateTime? dueDate = null;
        if (state is FindingState.RiskAccepted && await RevokeRiskAcceptancesAsync(id, actor) > 0)
        {
            comment = "Risk acceptance revoked." + (string.IsNullOrEmpty(comment) ? "" : " " + comment);
        }
        if (state is FindingState.FalsePositive or FindingState.RiskAccepted or FindingState.Resolved)
        {
            // the due date held the review or acceptance date; an open finding gets its SLA date again
            var profile = await profileService.GetDefaultAsync();
            dueDate = clock.UtcNow.AddDays(AssessmentService.SlaDays(profile, (Severity)entity.Severity));
        }
        return await SetStateAsync(entity, FindingState.Open, "Reopened", comment, actor, dueDate);
    }

    /// <summary>
    /// The finding is open again, so the accepted risk no longer holds: revokes it, or it would still count as accepted.
    /// Returns how many risk acceptances were revoked.
    /// </summary>
    private async Task<int> RevokeRiskAcceptancesAsync(string findingId, string actor)
    {
        var risks = await db.RiskAcceptances
            .Where(x => x.FindingId == findingId && (x.State == nameof(RiskAcceptanceState.Approved) || x.State == nameof(RiskAcceptanceState.Pending)))
            .ToListAsync();
        foreach (var risk in risks)
        {
            risk.State = nameof(RiskAcceptanceState.Revoked);
            risk.ModifiedBy = actor;
            risk.ModifiedDate = clock.UtcNow;
        }
        return risks.Count;
    }

    private async Task<Finding> SetStateAsync(FindingEntity entity, FindingState to, string type, string comment, string actor, DateTime? dueDate)
    {
        var from = Enum.Parse<FindingState>(entity.State);
        entity.State = to.ToString();
        if (dueDate.HasValue)
        {
            entity.DueDate = dueDate;
        }
        entity.ModifiedBy = actor;
        entity.ModifiedDate = clock.UtcNow;
        db.FindingEvents.Add(new FindingEventEntity
        {
            Id = Guid.NewGuid().ToString("N"), FindingId = entity.Id, Type = type, FromState = from.ToString(), ToState = to.ToString(),
            Actor = actor, ActorType = nameof(ActorType.User), Comment = comment, CreatedDate = clock.UtcNow,
        });
        await db.SaveChangesAsync();
        var model = entity.ToModel(new Finding());
        await eventPublisher.Publish(new FindingStateChangedEvent(model, from));
        return model;
    }

    public async Task AddEventAsync(FindingEvent findingEvent)
    {
        findingEvent.Id ??= Guid.NewGuid().ToString("N");
        findingEvent.CreatedDate = clock.UtcNow;
        db.FindingEvents.Add(FindingEventEntity.FromModel(findingEvent));
        await db.SaveChangesAsync();
    }

    /// <summary>Imports findings from earlier reviews, keyed by ExternalKey; importing twice changes nothing.</summary>
    public async Task<int> ImportAsync(IList<Finding> findings, string actor)
    {
        var now = clock.UtcNow;
        var count = 0;
        var profile = await profileService.GetDefaultAsync();
        foreach (var f in findings.Where(f => !string.IsNullOrEmpty(f.ExternalKey)))
        {
            var fingerprint = $"{ImportedFingerprintPrefix}{f.ExternalKey}";
            if (await db.Findings.AnyAsync(x => x.Fingerprint == fingerprint && x.ScenarioId == ""))
            {
                continue;
            }
            var model = ToImportedFinding(f, fingerprint, await ImportedControlIdAsync(f.ControlId), profile, now, actor);
            db.Findings.Add(new FindingEntity().FromModel(model, new PrimaryKeyResolvingMap()));
            db.FindingEvents.Add(new FindingEventEntity
            {
                Id = Guid.NewGuid().ToString("N"), FindingId = model.Id, Type = "Imported", ToState = model.State.ToString(), Actor = actor,
                ActorType = nameof(ActorType.User), Comment = $"Imported from {f.ExternalKey}" + (f.ExternalUrl is null ? "" : $" ({f.ExternalUrl})"),
                CreatedDate = now,
            });
            count++;
        }
        await db.SaveChangesAsync();
        return count;
    }

    /// <summary>A new real finding from an imported one; missing values get the defaults of an installation-wide finding.</summary>
    private static Finding ToImportedFinding(Finding f, string fingerprint, string controlId, Profile profile, DateTime now, string actor)
    {
        var severity = f.Severity == 0 ? Severity.High : f.Severity;
        return new Finding
        {
            Id = Guid.NewGuid().ToString("N"), Fingerprint = fingerprint, ControlId = controlId,
            Title = f.Title, Category = f.Category ?? ControlCategories.ApplicationHardening, Severity = severity,
            AssetType = f.AssetType ?? "installation", AssetKey = f.AssetKey ?? f.ExternalKey, AssetName = f.AssetName ?? "Installation",
            State = f.State == default ? FindingState.Open : f.State, FirstSeenDate = f.FirstSeenDate == default ? now : f.FirstSeenDate,
            LastSeenDate = now, DueDate = f.DueDate ?? now.AddDays(AssessmentService.SlaDays(profile, severity)),
            RemediationKind = RemediationKind.Guided, Detail = f.Detail, ExternalKey = f.ExternalKey, ExternalUrl = f.ExternalUrl,
            ResolvedDate = f.State == FindingState.Resolved ? now : null, ScenarioId = "", CreatedBy = actor, CreatedDate = now,
        };
    }

    /// <summary>
    /// An imported finding must not pass for a finding of an active control: the change flow would offer that control's automatic
    /// fix with the imported (caller-chosen) asset, and the assessment would resolve it as soon as the control's own assets pass.
    /// A colliding id keeps its text but gets a prefix.
    /// </summary>
    private async Task<string> ImportedControlIdAsync(string controlId)
    {
        if (string.IsNullOrWhiteSpace(controlId))
        {
            return "IMPORTED";
        }
        var id = controlId.Trim();
        if (id.StartsWith(ImportedControlPrefix, StringComparison.OrdinalIgnoreCase) || await controlRegistry.GetControlAsync(id) is null)
        {
            return TruncateControlId(id);
        }
        return TruncateControlId(ImportedControlPrefix + id);
    }

    private static string TruncateControlId(string id) => id.Length > MaxControlIdLength ? id[..MaxControlIdLength] : id;
}

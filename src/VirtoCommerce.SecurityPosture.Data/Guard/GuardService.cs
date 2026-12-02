using System;
using System.Collections.Generic;
using System.Globalization;
using System.Linq;
using System.Threading;
using System.Threading.Tasks;
using Microsoft.EntityFrameworkCore;
using Microsoft.Extensions.Logging;
using VirtoCommerce.Platform.Core.Events;
using VirtoCommerce.SecurityPosture.Core.Events;
using VirtoCommerce.SecurityPosture.Core.Models;
using VirtoCommerce.SecurityPosture.Core.Services;
using VirtoCommerce.SecurityPosture.Data.Models;
using VirtoCommerce.SecurityPosture.Data.Repositories;

namespace VirtoCommerce.SecurityPosture.Data.Guard;

/// <summary>
/// Security Guard: decides on risky operations before they run, keeps the audit trail, and runs the four-eyes flow
/// (request → approval by another person → one-time permit) for guarded operations and for lowering the level.
/// </summary>
public class GuardService(
    SecurityPostureDbContext db,
    GuardSettingsStore settingsStore,
    IGuardRuleProvider ruleProvider,
    GuardRuleEvaluator evaluator,
    IEventPublisher eventPublisher,
    ISecurityPostureClock clock,
    ILogger<GuardService> logger) : IGuardService
{
    public const string ReasonBreakGlass = "break-glass";
    public const string ReasonTrustedClient = "trusted client";
    public const string ReasonPermit = "permit";
    public const string SystemActor = "Security Guard";
    public const string NumberPrefix = "GR-";

    /// <summary>A pending request expires after this many days.</summary>
    public const int PendingDays = 7;
    private const int LastWeekDays = 7;
    private const int MaxSearchTake = 200;
    private const string LevelTargetKey = "guard-level";
    private const string LevelTargetName = "Guard level";
    private const string LockdownSeverity = "high";

    // ---------- Evaluate ----------

    public Task<GuardDecision> EvaluateAsync(GuardContext context, CancellationToken cancellationToken = default)
    {
        ArgumentNullException.ThrowIfNull(context);
        return EvaluateCoreAsync(context, cancellationToken);
    }

    private async Task<GuardDecision> EvaluateCoreAsync(GuardContext context, CancellationToken cancellationToken)
    {
        var config = await settingsStore.ReadAsync();
        var level = config.EffectiveLevel(clock.UtcNow);

        if (config.IsBreakGlass(context.Actor))
        {
            return await AllowBreakGlassAsync(context, level, cancellationToken);
        }
        if (level == GuardLevel.Lockdown)
        {
            return await StopForLockdownAsync(context, config, cancellationToken);
        }
        if (context.Operation == GuardOperations.SignIn)
        {
            return new GuardDecision { Action = GuardAction.Allow, Level = level };
        }

        var rule = await FindRuleAsync(context);
        if (rule is null)
        {
            return new GuardDecision { Action = GuardAction.Allow, Level = level };
        }
        if (config.IsTrustedClient(context.Client))
        {
            var trusted = Decide(GuardAction.Allow, level, rule, GuardMessages.TrustedClient(context.Client));
            return await RecordAsync(context, trusted, rule, ReasonTrustedClient, cancellationToken);
        }

        return await ApplyRuleAsync(context, level, rule, cancellationToken);
    }

    /// <summary>What the rule says at the level: record, ask for approval, block, or let through.</summary>
    private async Task<GuardDecision> ApplyRuleAsync(GuardContext context, GuardLevel level, GuardRule rule, CancellationToken cancellationToken)
    {
        var action = GuardRuleParser.ActionFor(rule, level);
        if (context.AfterTheFact && action != GuardAction.Allow)
        {
            // it already happened: there is nothing to stop, only to record
            action = GuardAction.Notify;
        }
        return action switch
        {
            GuardAction.Notify => await RecordAsync(context, Decide(GuardAction.Notify, level, rule, GuardMessages.Recorded(context, rule)), rule, null, cancellationToken),
            GuardAction.RequireApproval => await RequireApprovalAsync(context, level, rule, cancellationToken),
            GuardAction.Block => await RecordAsync(context, Decide(GuardAction.Block, level, rule, GuardMessages.Blocked(context, rule)), rule, null, cancellationToken),
            _ => new GuardDecision { Action = GuardAction.Allow, Level = level, RuleId = rule.Id, RuleTitle = rule.Title },
        };
    }

    private async Task<GuardDecision> AllowBreakGlassAsync(GuardContext context, GuardLevel level, CancellationToken cancellationToken)
    {
        var allow = new GuardDecision { Action = GuardAction.Allow, Level = level, Message = GuardMessages.BreakGlass(context.Actor) };
        // sign-in is recorded only in lockdown, when only break-glass accounts can sign in
        if (context.Operation == GuardOperations.SignIn && level != GuardLevel.Lockdown)
        {
            return allow;
        }
        var rule = context.Operation == GuardOperations.SignIn ? null : await FindRuleAsync(context);
        allow.RuleId = rule?.Id;
        allow.RuleTitle = rule?.Title;
        return await RecordAsync(context, allow, rule, ReasonBreakGlass, cancellationToken);
    }

    private async Task<GuardDecision> StopForLockdownAsync(GuardContext context, GuardConfig config, CancellationToken cancellationToken)
    {
        var rule = context.Operation == GuardOperations.SignIn ? null : await FindRuleAsync(context);
        var decision = context.AfterTheFact
            ? Decide(GuardAction.Notify, GuardLevel.Lockdown, rule, GuardMessages.Recorded(context, rule))
            : Decide(GuardAction.Block, GuardLevel.Lockdown, rule, GuardMessages.Lockdown(config.LockdownUntil));
        return await RecordAsync(context, decision, rule, null, cancellationToken, rule?.Severity ?? LockdownSeverity);
    }

    private async Task<GuardRule> FindRuleAsync(GuardContext context)
    {
        var rules = (await ruleProvider.GetRulesAsync()).Where(r => r.On == context.Operation).ToList();
        if (rules.Count == 0)
        {
            return null;
        }
        var variables = GuardRuleEvaluator.ToVariables(context);
        return rules.FirstOrDefault(r => evaluator.Matches(r, variables));
    }

    private static GuardDecision Decide(GuardAction action, GuardLevel level, GuardRule rule, string message) => new()
    {
        Action = action, Level = level, RuleId = rule?.Id, RuleTitle = rule?.Title, Message = message,
    };

    /// <summary>A matching permit lets the operation through once; otherwise the (new or pending) request to approve.</summary>
    private async Task<GuardDecision> RequireApprovalAsync(GuardContext context, GuardLevel level, GuardRule rule, CancellationToken cancellationToken)
    {
        var now = clock.UtcNow;
        var fingerprint = GuardFingerprint.Compute(context);
        var candidates = await db.GuardRequests
            .Where(x => x.Fingerprint == fingerprint && x.Kind == GuardRequestKinds.Operation
                && (x.State == nameof(GuardRequestState.Approved) || x.State == nameof(GuardRequestState.Pending)))
            .OrderBy(x => x.CreatedDate)
            .ToListAsync(cancellationToken);
        var mine = candidates.Where(x => string.Equals(x.RequestedBy, context.Actor, StringComparison.OrdinalIgnoreCase) && x.ExpiresDate > now).ToList();

        var permit = mine.FirstOrDefault(x => x.State == nameof(GuardRequestState.Approved) && x.UsedDate is null);
        if (permit is not null)
        {
            permit.State = nameof(GuardRequestState.Used);
            permit.UsedDate = now;
            permit.ModifiedBy = context.Actor;
            permit.ModifiedDate = now;
            await db.SaveChangesAsync(cancellationToken);
            await PublishAsync(new GuardRequestStateChangedEvent(permit.ToModel()));
            var allowed = Decide(GuardAction.Allow, level, rule, GuardMessages.Permit(permit.Number));
            allowed.PermitId = permit.Id;
            allowed.RequestNumber = permit.Number;
            return await RecordAsync(context, allowed, rule, ReasonPermit, cancellationToken);
        }

        var request = mine.FirstOrDefault(x => x.State == nameof(GuardRequestState.Pending))
            ?? await CreateOperationRequestAsync(context, rule, fingerprint, now, cancellationToken);
        var decision = Decide(GuardAction.RequireApproval, level, rule, GuardMessages.NeedsApproval(context, request.Number));
        decision.RequestId = request.Id;
        decision.RequestNumber = request.Number;
        return await RecordAsync(context, decision, rule, null, cancellationToken);
    }

    private async Task<GuardRequestEntity> CreateOperationRequestAsync(GuardContext context, GuardRule rule, string fingerprint, DateTime now, CancellationToken cancellationToken)
    {
        var request = new GuardRequest
        {
            Id = Guid.NewGuid().ToString("N"),
            Number = await NextNumberAsync(cancellationToken),
            Kind = GuardRequestKinds.Operation,
            Operation = context.Operation,
            RuleId = rule.Id,
            RuleTitle = rule.Title,
            Summary = GuardMessages.What(context),
            TargetKey = context.TargetKey,
            TargetName = context.TargetName,
            Fingerprint = fingerprint,
            RequestedBy = context.Actor,
            Client = context.Client,
            State = GuardRequestState.Pending,
            ExpiresDate = now.AddDays(PendingDays),
            Old = context.Old,
            New = context.New,
            CreatedBy = context.Actor,
            CreatedDate = now,
        };
        var entity = new GuardRequestEntity().FromModel(request);
        db.GuardRequests.Add(entity);
        await db.SaveChangesAsync(cancellationToken);
        await PublishAsync(new GuardRequestStateChangedEvent(entity.ToModel()));
        return entity;
    }

    /// <summary>One more than the highest number given so far (GR-0001, GR-0002, ...).</summary>
    private async Task<string> NextNumberAsync(CancellationToken cancellationToken)
    {
        var numbers = await db.GuardRequests.AsNoTracking().Where(x => x.Number.StartsWith(NumberPrefix)).Select(x => x.Number).ToListAsync(cancellationToken);
        var max = numbers
            .Select(n => int.TryParse(n.AsSpan(NumberPrefix.Length), NumberStyles.None, CultureInfo.InvariantCulture, out var v) ? v : 0)
            .DefaultIfEmpty(0)
            .Max();
        return $"{NumberPrefix}{max + 1:0000}";
    }

    /// <summary>Stores the decision as a guard event and tells integrators about everything but a plain Allow.</summary>
    private async Task<GuardDecision> RecordAsync(GuardContext context, GuardDecision decision, GuardRule rule, string reason, CancellationToken cancellationToken, string severity = null)
    {
        var guardEvent = new GuardEvent
        {
            Id = Guid.NewGuid().ToString("N"),
            CreatedDate = clock.UtcNow,
            Operation = context.Operation,
            Action = decision.Action,
            Level = decision.Level,
            RuleId = decision.RuleId,
            RuleTitle = decision.RuleTitle,
            Severity = severity ?? rule?.Severity,
            Actor = context.Actor,
            Client = context.Client,
            IpAddress = context.IpAddress,
            TargetKey = context.TargetKey,
            TargetName = context.TargetName,
            Summary = GuardMessages.What(context),
            RequestId = decision.RequestId,
            PermitId = decision.PermitId,
            AfterTheFact = context.AfterTheFact,
            Reason = reason,
        };
        db.GuardEvents.Add(GuardEventEntity.FromModel(guardEvent));
        await db.SaveChangesAsync(cancellationToken);
        decision.EventId = guardEvent.Id;
        if (decision.Action != GuardAction.Allow)
        {
            await PublishAsync(new GuardDecisionEvent(decision, guardEvent));
        }
        return decision;
    }

    // integrators' handlers never break the guarded operation or the approval
    private async Task PublishAsync<TEvent>(TEvent @event) where TEvent : DomainEvent
    {
        try
        {
            await eventPublisher.Publish(@event);
        }
        catch (Exception ex)
        {
            logger.LogWarning(ex, "Security Guard: a handler of {Event} failed", typeof(TEvent).Name);
        }
    }

    // ---------- Status and rules ----------

    public async Task<GuardStatus> GetStatusAsync()
    {
        var config = await settingsStore.ReadAsync();
        var now = clock.UtcNow;
        var level = config.EffectiveLevel(now);
        var since = now.AddDays(-LastWeekDays);
        var counts = await db.GuardEvents.AsNoTracking().Where(x => x.CreatedDate >= since)
            .GroupBy(x => x.Action).Select(g => new { Action = g.Key, Count = g.Count() }).ToListAsync();
        var lastWeek = new Dictionary<string, int>();
        foreach (var action in new[] { GuardAction.Notify, GuardAction.RequireApproval, GuardAction.Block })
        {
            lastWeek[action.ToString()] = counts.FirstOrDefault(c => c.Action == action.ToString())?.Count ?? 0;
        }
        var pending = await db.GuardRequests.AsNoTracking()
            .Where(x => x.State == nameof(GuardRequestState.Pending) && (x.ExpiresDate == null || x.ExpiresDate > now)).ToListAsync();
        return new GuardStatus
        {
            Level = level,
            LockdownUntil = level == GuardLevel.Lockdown ? config.LockdownUntil : null,
            BreakGlassUsers = config.BreakGlassUsers,
            TrustedClients = config.TrustedClients,
            PermitMinutes = config.PermitMinutes,
            Rules = await GetRulesAsync(),
            PendingRequests = pending.Count,
            LastWeek = lastWeek,
            PendingLevelRequest = pending.Where(x => x.Kind == GuardRequestKinds.LowerLevel).OrderByDescending(x => x.CreatedDate).FirstOrDefault()?.ToModel(),
        };
    }

    public Task<IList<GuardRule>> GetRulesAsync() => ruleProvider.GetRulesAsync();

    // ---------- Level ----------

    public Task<GuardStatus> SetLevelAsync(GuardLevelRequest request, string actor)
    {
        ArgumentNullException.ThrowIfNull(request);
        if (!Enum.IsDefined(request.Level))
        {
            throw new InvalidOperationException("The guard level must be 0 (Observe), 1 (Guarded), 2 (Strict) or 3 (Lockdown).");
        }
        return SetLevelCoreAsync(request, actor);
    }

    private async Task<GuardStatus> SetLevelCoreAsync(GuardLevelRequest request, string actor)
    {
        var config = await settingsStore.ReadAsync();
        var current = config.EffectiveLevel(clock.UtcNow);
        if (request.Level > current)
        {
            await RaiseAsync(request, current, config, actor);
        }
        else if (request.Level < current)
        {
            if (current == GuardLevel.Lockdown && config.IsBreakGlass(actor))
            {
                await ApplyLevelAsync(current, request.Level, null, actor, $"{actor} (break-glass) ended the lockdown.");
            }
            else
            {
                await RequestLowerAsync(request, current, actor);
            }
        }
        return await GetStatusAsync();
    }

    private async Task RaiseAsync(GuardLevelRequest request, GuardLevel current, GuardConfig config, string actor)
    {
        DateTime? until = null;
        if (request.Level == GuardLevel.Lockdown)
        {
            if (config.BreakGlassUsers.Count == 0)
            {
                throw new InvalidOperationException(
                    "Lockdown needs at least one break-glass account (setting SecurityPosture.Guard.BreakGlassUsers); otherwise nobody could sign in.");
            }
            var hours = request.Hours ?? config.LockdownHours;
            if (hours <= 0)
            {
                throw new InvalidOperationException("Give the lockdown a length of at least one hour.");
            }
            until = clock.UtcNow.AddHours(hours);
        }
        // a pending request to lower the level was made before the raise; approving it now would undo the raise
        var now = clock.UtcNow;
        var stale = await db.GuardRequests
            .Where(x => x.Kind == GuardRequestKinds.LowerLevel && x.State == nameof(GuardRequestState.Pending)).ToListAsync();
        foreach (var entity in stale)
        {
            entity.State = nameof(GuardRequestState.Expired);
            entity.Comment = $"The level was raised to {GuardMessages.LevelName(request.Level)} after this request.";
            entity.ModifiedBy = actor;
            entity.ModifiedDate = now;
        }
        var note = until is null ? string.Empty : $" Lockdown ends on its own at {GuardMessages.Format(until.Value)}.";
        await ApplyLevelAsync(current, request.Level, until, actor, $"{actor} raised the guard level.{note}{CommentSuffix(request.Comment)}");
        foreach (var entity in stale)
        {
            await PublishAsync(new GuardRequestStateChangedEvent(entity.ToModel()));
        }
    }

    private async Task RequestLowerAsync(GuardLevelRequest request, GuardLevel current, string actor)
    {
        var now = clock.UtcNow;
        var pending = await db.GuardRequests.AsNoTracking()
            .Where(x => x.Kind == GuardRequestKinds.LowerLevel && x.State == nameof(GuardRequestState.Pending) && x.ExpiresDate > now)
            .OrderByDescending(x => x.CreatedDate).FirstOrDefaultAsync();
        if (pending is not null)
        {
            if (pending.Level == (int)request.Level && string.Equals(pending.RequestedBy, actor, StringComparison.OrdinalIgnoreCase))
            {
                return;
            }
            throw new InvalidOperationException(
                $"{pending.Number} already asks to lower the level to {GuardMessages.LevelName((GuardLevel)(pending.Level ?? 0))}; approve or reject it first.");
        }
        var model = new GuardRequest
        {
            Id = Guid.NewGuid().ToString("N"),
            Number = await NextNumberAsync(CancellationToken.None),
            Kind = GuardRequestKinds.LowerLevel,
            Operation = GuardOperations.LevelChanging,
            Summary = $"Lower the guard level from {GuardMessages.LevelName(current)} to {GuardMessages.LevelName(request.Level)}",
            TargetKey = LevelTargetKey,
            TargetName = LevelTargetName,
            RequestedBy = actor,
            State = GuardRequestState.Pending,
            Comment = request.Comment,
            ExpiresDate = now.AddDays(PendingDays),
            Level = request.Level,
            CreatedBy = actor,
            CreatedDate = now,
        };
        var entity = new GuardRequestEntity().FromModel(model);
        db.GuardRequests.Add(entity);
        await db.SaveChangesAsync();
        await PublishAsync(new GuardRequestStateChangedEvent(entity.ToModel()));
    }

    /// <summary>Writes the level (and the lockdown end) and records the change in the audit trail.</summary>
    private async Task ApplyLevelAsync(GuardLevel from, GuardLevel to, DateTime? lockdownUntil, string actor, string summary)
    {
        await settingsStore.WriteLevelAsync(to, to == GuardLevel.Lockdown ? lockdownUntil : null);
        db.GuardEvents.Add(new GuardEventEntity
        {
            Id = Guid.NewGuid().ToString("N"),
            CreatedDate = clock.UtcNow,
            Operation = GuardOperations.LevelChanging,
            Action = nameof(GuardAction.Notify),
            Level = (int)to,
            Severity = to < from ? LockdownSeverity : null,
            Actor = actor,
            TargetKey = LevelTargetKey,
            TargetName = LevelTargetName,
            Summary = GuardColumns.Truncate($"Guard level {GuardMessages.LevelName(from)} → {GuardMessages.LevelName(to)}. {summary}", GuardColumns.Summary),
        });
        await db.SaveChangesAsync();
    }

    private static string CommentSuffix(string comment) => string.IsNullOrWhiteSpace(comment) ? string.Empty : $" Comment: {comment.Trim()}";

    // ---------- Approvals ----------

    public async Task<GuardRequest> ApproveAsync(string requestId, string approver, string comment)
    {
        var entity = await GetPendingForDecisionAsync(requestId, approver, "approved");
        var now = clock.UtcNow;
        entity.State = nameof(GuardRequestState.Approved);
        entity.DecidedBy = approver;
        entity.DecidedDate = now;
        entity.ModifiedBy = approver;
        entity.ModifiedDate = now;
        if (!string.IsNullOrWhiteSpace(comment))
        {
            entity.Comment = GuardColumns.Truncate(comment.Trim(), GuardColumns.Comment);
        }
        if (entity.Kind == GuardRequestKinds.LowerLevel)
        {
            var config = await settingsStore.ReadAsync();
            var to = (GuardLevel)(entity.Level ?? (int)config.Level);
            entity.UsedDate = now;
            entity.ExpiresDate = null;
            await ApplyLevelAsync(config.EffectiveLevel(now), to, null, approver,
                $"{approver} approved {entity.Number} of {entity.RequestedBy}.{CommentSuffix(comment)}");
        }
        else
        {
            var config = await settingsStore.ReadAsync();
            entity.ExpiresDate = now.AddMinutes(config.PermitMinutes);
            await db.SaveChangesAsync();
        }
        var model = entity.ToModel();
        await PublishAsync(new GuardRequestStateChangedEvent(model));
        return model;
    }

    public async Task<GuardRequest> RejectAsync(string requestId, string approver, string comment)
    {
        var entity = await GetPendingForDecisionAsync(requestId, approver, "rejected");
        var now = clock.UtcNow;
        entity.State = nameof(GuardRequestState.Rejected);
        entity.DecidedBy = approver;
        entity.DecidedDate = now;
        entity.ModifiedBy = approver;
        entity.ModifiedDate = now;
        if (!string.IsNullOrWhiteSpace(comment))
        {
            entity.Comment = GuardColumns.Truncate(comment.Trim(), GuardColumns.Comment);
        }
        await db.SaveChangesAsync();
        var model = entity.ToModel();
        await PublishAsync(new GuardRequestStateChangedEvent(model));
        return model;
    }

    /// <summary>The request, if it is pending, not expired and decided by another person than the requester.</summary>
    private async Task<GuardRequestEntity> GetPendingForDecisionAsync(string requestId, string decider, string verb)
    {
        var entity = await db.GuardRequests.FirstOrDefaultAsync(x => x.Id == requestId)
            ?? throw new InvalidOperationException("Guard request not found.");
        if (entity.State != nameof(GuardRequestState.Pending))
        {
            throw new InvalidOperationException($"{entity.Number} is {entity.State}; only a pending request can be {verb}.");
        }
        if (entity.ExpiresDate is { } expires && expires <= clock.UtcNow)
        {
            entity.State = nameof(GuardRequestState.Expired);
            await db.SaveChangesAsync();
            throw new InvalidOperationException($"{entity.Number} has expired; repeat the operation to ask again.");
        }
        if (string.IsNullOrEmpty(decider) || string.Equals(entity.RequestedBy, decider, StringComparison.OrdinalIgnoreCase))
        {
            throw new InvalidOperationException($"{entity.Number} was requested by you; another person must decide on it.");
        }
        return entity;
    }

    // ---------- Search ----------

    public async Task<GuardEventSearchResult> SearchEventsAsync(GuardEventSearchCriteria criteria)
    {
        criteria ??= new GuardEventSearchCriteria();
        var query = db.GuardEvents.AsNoTracking();
        if (!string.IsNullOrWhiteSpace(criteria.Keyword))
        {
            query = WithKeyword(query, criteria.Keyword.Trim());
        }
        if (criteria.Actions is { Count: > 0 })
        {
            var actions = criteria.Actions.Select(a => a.ToString()).ToList();
            query = query.Where(x => actions.Contains(x.Action));
        }
        if (!string.IsNullOrWhiteSpace(criteria.Operation))
        {
            query = query.Where(x => x.Operation == criteria.Operation);
        }
        if (criteria.Since is { } since)
        {
            query = query.Where(x => x.CreatedDate >= since);
        }
        var total = await query.CountAsync();
        var items = await query.OrderByDescending(x => x.CreatedDate).ThenByDescending(x => x.Id)
            .Skip(Math.Max(0, criteria.Skip)).Take(Math.Clamp(criteria.Take, 0, MaxSearchTake)).ToListAsync();
        return new GuardEventSearchResult { TotalCount = total, Results = items.Select(x => x.ToModel()).ToList() };
    }

    private static IQueryable<GuardEventEntity> WithKeyword(IQueryable<GuardEventEntity> query, string keyword) =>
        query.Where(x => x.Actor.Contains(keyword) || x.TargetKey.Contains(keyword) || x.TargetName.Contains(keyword)
            || x.Summary.Contains(keyword) || x.RuleId.Contains(keyword) || x.Client.Contains(keyword));

    public async Task<GuardRequestSearchResult> SearchRequestsAsync(GuardRequestSearchCriteria criteria)
    {
        criteria ??= new GuardRequestSearchCriteria();
        var query = db.GuardRequests.AsNoTracking();
        if (criteria.States is { Count: > 0 })
        {
            var states = criteria.States.Select(s => s.ToString()).ToList();
            query = query.Where(x => states.Contains(x.State));
        }
        if (!string.IsNullOrWhiteSpace(criteria.RequestedBy))
        {
            query = query.Where(x => x.RequestedBy == criteria.RequestedBy);
        }
        var total = await query.CountAsync();
        var items = await query.OrderByDescending(x => x.CreatedDate).ThenByDescending(x => x.Id)
            .Skip(Math.Max(0, criteria.Skip)).Take(Math.Clamp(criteria.Take, 0, MaxSearchTake)).ToListAsync();
        return new GuardRequestSearchResult { TotalCount = total, Results = items.Select(x => x.ToModel()).ToList() };
    }

    public async Task<GuardRequest> GetRequestAsync(string id) =>
        (await db.GuardRequests.AsNoTracking().FirstOrDefaultAsync(x => x.Id == id))?.ToModel();

    // ---------- Maintenance ----------

    // pending requests and approved, unused operation permits can expire; level requests are used when approved
    private static readonly System.Linq.Expressions.Expression<Func<GuardRequestEntity, bool>> _isWaitingOrUnusedPermit = x =>
        x.State == nameof(GuardRequestState.Pending) || (x.State == nameof(GuardRequestState.Approved) && x.Kind == GuardRequestKinds.Operation);

    private async Task EndLockdownIfDueAsync(DateTime now)
    {
        var config = await settingsStore.ReadAsync();
        if (config.Level == GuardLevel.Lockdown && config.LockdownUntil is { } until && until <= now)
        {
            await ApplyLevelAsync(GuardLevel.Lockdown, GuardLevel.Strict, null, SystemActor,
                $"The lockdown ended on its own at {GuardMessages.Format(until)}.");
        }
    }

    public async Task ExpireAsync()
    {
        var now = clock.UtcNow;
        await EndLockdownIfDueAsync(now);
        var expired = await db.GuardRequests.Where(x => x.ExpiresDate != null && x.ExpiresDate <= now).Where(_isWaitingOrUnusedPermit).ToListAsync();
        foreach (var entity in expired)
        {
            entity.State = nameof(GuardRequestState.Expired);
            entity.ModifiedBy = SystemActor;
            entity.ModifiedDate = now;
        }
        if (expired.Count == 0)
        {
            return;
        }
        await db.SaveChangesAsync();
        foreach (var entity in expired)
        {
            await PublishAsync(new GuardRequestStateChangedEvent(entity.ToModel()));
        }
    }
}

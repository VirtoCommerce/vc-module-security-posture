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
using GuardSettings = VirtoCommerce.SecurityPosture.Core.ModuleConstants.Settings.Guard;

namespace VirtoCommerce.SecurityPosture.Data.Guard;

/// <summary>
/// Security Guard: decides on risky operations before they run, keeps the audit trail, and manages the mode, the
/// operators and their temporary access. Everything that weakens the guard waits for a second person.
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
    public const string ReasonTrustedClient = "trusted client";
    public const string ReasonAccess = "access";
    public const string ReasonEmergencyAccess = "emergency access";
    public const string SystemActor = "Security Guard";
    public const string NumberPrefix = "GR-";

    /// <summary>A pending request expires after this many days.</summary>
    public const int PendingDays = 7;
    /// <summary>Access asked for from a refusal lasts this long once approved.</summary>
    public const int DefaultAccessHours = 1;
    private const int LastWeekDays = 7;
    private const int MaxSearchTake = 200;
    private const string HighSeverity = "high";
    private const string ModeTargetKey = "guard-mode";
    private const string ModeTargetName = "Guard mode";
    private const string OperatorsTargetKey = "guard-operators";
    private const string OperatorsTargetName = "Guard operators";

    // ---------- Evaluate ----------

    public Task<GuardDecision> EvaluateAsync(GuardContext context, CancellationToken cancellationToken = default)
    {
        ArgumentNullException.ThrowIfNull(context);
        return EvaluateCoreAsync(context, cancellationToken);
    }

    private async Task<GuardDecision> EvaluateCoreAsync(GuardContext context, CancellationToken cancellationToken)
    {
        var config = await settingsStore.ReadAsync();
        var mode = config.Mode;
        if (mode == GuardMode.Off || context.Operation == GuardOperations.SignIn)
        {
            return new GuardDecision { Action = GuardAction.Allow, Mode = mode };
        }

        var rule = await FindRuleAsync(context);
        if (rule is null)
        {
            return new GuardDecision { Action = GuardAction.Allow, Mode = mode };
        }
        // Observe, a rule that only records, or a change that already happened: there is nothing to stop
        if (mode == GuardMode.Observe || rule.Protect == GuardProtect.Notify || context.AfterTheFact)
        {
            return await RecordAsync(context, Decide(GuardAction.Notify, mode, rule, GuardMessages.Recorded(context, rule)), rule, null, cancellationToken);
        }
        if (config.IsTrustedClient(context.Client))
        {
            return await RecordAsync(context, Decide(GuardAction.Allow, mode, rule, GuardMessages.TrustedClient(context.Client)), rule, ReasonTrustedClient, cancellationToken);
        }
        if (!config.IsOperator(context.Actor))
        {
            return await RecordAsync(context, Decide(GuardAction.Block, mode, rule, GuardMessages.OnlyOperators(context)), rule, null, cancellationToken);
        }

        // access covers every risky change: who, for how long and why is what the second person decides
        var now = clock.UtcNow;
        var access = (await ActiveAccessAsync(now, cancellationToken)).FirstOrDefault(a => Contains(a.Users, context.Actor));
        if (access is not null)
        {
            var allowed = Decide(GuardAction.Allow, mode, rule, GuardMessages.ByAccess(access.Number));
            allowed.PermitId = access.Id;
            allowed.RequestNumber = access.Number;
            var reason = $"{(access.Emergency ? ReasonEmergencyAccess : ReasonAccess)} {access.Number}";
            return await RecordAsync(context, allowed, rule, reason, cancellationToken);
        }

        var request = await FindPendingAccessAsync(context.Actor, now, cancellationToken)
            ?? await CreateAccessAsync([context.Actor], DefaultAccessHours, $"Asked for when Security Guard stopped: {GuardMessages.What(context)}",
                emergency: false, context.Actor, approvedBy: null, now, cancellationToken);
        var decision = Decide(GuardAction.RequireApproval, mode, rule, GuardMessages.NeedsAccess(context, request.Number));
        decision.RequestId = request.Id;
        decision.RequestNumber = request.Number;
        return await RecordAsync(context, decision, rule, null, cancellationToken);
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

    private static GuardDecision Decide(GuardAction action, GuardMode mode, GuardRule rule, string message) => new()
    {
        Action = action, Mode = mode, RuleId = rule?.Id, RuleTitle = rule?.Title, Message = message,
    };

    /// <summary>Stores the decision as a guard event and tells integrators about everything but a plain Allow.</summary>
    private async Task<GuardDecision> RecordAsync(GuardContext context, GuardDecision decision, GuardRule rule, string reason, CancellationToken cancellationToken)
    {
        var guardEvent = new GuardEvent
        {
            Id = NewId(),
            CreatedDate = clock.UtcNow,
            Operation = context.Operation,
            Action = decision.Action,
            Mode = decision.Mode,
            RuleId = decision.RuleId,
            RuleTitle = decision.RuleTitle,
            Severity = rule?.Severity,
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

    /// <summary>An audit-trail entry of the guard's own changes: mode, operators, access.</summary>
    private void AddAdminEvent(string operation, GuardMode mode, string actor, string targetKey, string targetName, string summary, string severity = null, string requestId = null)
    {
        db.GuardEvents.Add(new GuardEventEntity
        {
            Id = NewId(),
            CreatedDate = clock.UtcNow,
            Operation = operation,
            Action = nameof(GuardAction.Notify),
            Level = (int)mode,
            Severity = severity,
            Actor = actor,
            TargetKey = GuardColumns.Truncate(targetKey, GuardColumns.Name),
            TargetName = GuardColumns.Truncate(targetName, GuardColumns.Title),
            Summary = GuardColumns.Truncate(summary, GuardColumns.Summary),
            RequestId = requestId,
        });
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

    private static string NewId() => Guid.NewGuid().ToString("N");

    private static bool Contains(IEnumerable<string> names, string name) =>
        !string.IsNullOrEmpty(name) && names.Contains(name, StringComparer.OrdinalIgnoreCase);

    private static string CommentSuffix(string comment) => string.IsNullOrWhiteSpace(comment) ? string.Empty : $" Comment: {comment.Trim()}";

    // ---------- Access ----------

    /// <summary>The access a request of kind access describes.</summary>
    public static GuardAccess ToAccess(GuardRequest request)
    {
        var values = request.New ?? new Dictionary<string, object>();
        return new GuardAccess
        {
            Id = request.Id,
            Number = request.Number,
            Users = Strings(values, GuardRequestKeys.Users),
            Hours = values.TryGetValue(GuardRequestKeys.Hours, out var hours) ? Convert.ToInt32(hours, CultureInfo.InvariantCulture) : DefaultAccessHours,
            Emergency = values.TryGetValue(GuardRequestKeys.Emergency, out var emergency) && emergency is true,
            State = request.State,
            RequestedBy = request.RequestedBy,
            GivenBy = request.DecidedBy,
            GivenDate = request.DecidedDate,
            Until = request.State == GuardRequestState.Approved ? request.ExpiresDate : null,
            Reason = request.Comment,
        };
    }

    internal static IList<string> Strings(IDictionary<string, object> values, string key) =>
        values.TryGetValue(key, out var value) && value is System.Collections.IEnumerable items and not string
            ? items.Cast<object>().Select(x => Convert.ToString(x, CultureInfo.InvariantCulture)).Where(x => !string.IsNullOrEmpty(x)).ToList()
            : [];

    private async Task<List<GuardAccess>> ActiveAccessAsync(DateTime now, CancellationToken cancellationToken)
    {
        var entities = await db.GuardRequests.AsNoTracking()
            .Where(x => x.Kind == GuardRequestKinds.Access && x.State == nameof(GuardRequestState.Approved) && x.ExpiresDate > now)
            .OrderBy(x => x.ExpiresDate)
            .ToListAsync(cancellationToken);
        return entities.Select(x => ToAccess(x.ToModel())).ToList();
    }

    /// <summary>The actor's own pending request for access, to reuse instead of asking again.</summary>
    private async Task<GuardRequestEntity> FindPendingAccessAsync(string actor, DateTime now, CancellationToken cancellationToken)
    {
        var pending = await db.GuardRequests.AsNoTracking()
            .Where(x => x.Kind == GuardRequestKinds.Access && x.State == nameof(GuardRequestState.Pending) && x.RequestedBy == actor && x.ExpiresDate > now)
            .OrderBy(x => x.CreatedDate)
            .ToListAsync(cancellationToken);
        return pending.FirstOrDefault(x =>
        {
            var access = ToAccess(x.ToModel());
            return access.Users.Count == 1 && Contains(access.Users, actor);
        });
    }

    private async Task<GuardRequestEntity> CreateAccessAsync(IList<string> users, int hours, string reason, bool emergency,
        string actor, string approvedBy, DateTime now, CancellationToken cancellationToken)
    {
        var approved = approvedBy is not null;
        var model = new GuardRequest
        {
            Id = NewId(),
            Number = await NextNumberAsync(cancellationToken),
            Kind = GuardRequestKinds.Access,
            Operation = GuardOperations.AccessChanging,
            Summary = GuardColumns.Truncate((emergency ? "Emergency " : string.Empty) + GuardMessages.Access(users, hours), GuardColumns.Summary),
            TargetKey = GuardColumns.Truncate(string.Join(",", users), GuardColumns.Name),
            TargetName = "Risky changes",
            RequestedBy = actor,
            State = approved ? GuardRequestState.Approved : GuardRequestState.Pending,
            DecidedBy = approvedBy,
            DecidedDate = approved ? now : null,
            Comment = GuardColumns.Truncate(reason?.Trim(), GuardColumns.Comment),
            ExpiresDate = approved ? now.AddHours(hours) : now.AddDays(PendingDays),
            New = new Dictionary<string, object>
            {
                [GuardRequestKeys.Users] = users.ToList(),
                [GuardRequestKeys.Hours] = hours,
                [GuardRequestKeys.Emergency] = emergency,
            },
            CreatedBy = actor,
            CreatedDate = now,
        };
        var entity = new GuardRequestEntity().FromModel(model);
        db.GuardRequests.Add(entity);
        if (approved)
        {
            AddAdminEvent(GuardOperations.AccessChanging, GuardMode.Protect, actor, model.TargetKey, model.TargetName,
                $"{model.Summary}, until {GuardMessages.Format(model.ExpiresDate.Value)} ({model.Number}). Reason: {model.Comment}",
                emergency ? HighSeverity : null, model.Id);
        }
        await db.SaveChangesAsync(cancellationToken);
        await PublishAsync(new GuardRequestStateChangedEvent(entity.ToModel()));
        return entity;
    }

    public Task<GuardRequest> GiveAccessAsync(GuardAccessRequest request, string actor, bool canGive)
    {
        ArgumentNullException.ThrowIfNull(request);
        if (string.IsNullOrEmpty(actor))
        {
            throw new InvalidOperationException("Sign in to ask for access.");
        }
        return GiveAccessCoreAsync(request, actor, canGive);
    }

    private async Task<GuardRequest> GiveAccessCoreAsync(GuardAccessRequest request, string actor, bool canGive)
    {
        var config = await settingsStore.ReadAsync();
        var users = Normalize(request.Users);
        if (users.Count == 0)
        {
            throw new InvalidOperationException("Name at least one operator.");
        }
        if (users.FirstOrDefault(u => !config.IsOperator(u)) is { } notOperator)
        {
            throw new InvalidOperationException($"{notOperator} is not an operator of Security Guard; add them to the operators first.");
        }
        if (string.IsNullOrWhiteSpace(request.Reason))
        {
            throw new InvalidOperationException("Say why the access is needed.");
        }
        var now = clock.UtcNow;

        if (request.Emergency)
        {
            if (users.Count != 1 || !Contains(users, actor))
            {
                throw new InvalidOperationException("Emergency access is only for yourself.");
            }
            var emergency = await CreateAccessAsync(users, GuardSettings.MaxEmergencyHours, request.Reason, emergency: true, actor, approvedBy: actor, now, CancellationToken.None);
            return emergency.ToModel();
        }

        if (request.Hours < 1 || request.Hours > GuardSettings.MaxAccessHours)
        {
            throw new InvalidOperationException($"Access lasts from 1 to {GuardSettings.MaxAccessHours} hours.");
        }
        if (Contains(users, actor))
        {
            // access for yourself always waits for another person
            var pending = await CreateAccessAsync(users, request.Hours, request.Reason, emergency: false, actor, approvedBy: null, now, CancellationToken.None);
            await SupersedeOwnRequestsAsync(actor, pending, now);
            return pending.ToModel();
        }
        if (!canGive)
        {
            throw new InvalidOperationException("Only a security officer can give access to other people; ask for access for yourself.");
        }
        var given = await CreateAccessAsync(users, request.Hours, request.Reason, emergency: false, actor, approvedBy: actor, now, CancellationToken.None);
        return given.ToModel();
    }

    /// <summary>
    /// The actor's earlier pending requests for access for themself alone (the ones made when the guard stopped a change):
    /// the new request replaces them, so the approver decides once.
    /// </summary>
    private async Task SupersedeOwnRequestsAsync(string actor, GuardRequestEntity replacement, DateTime now)
    {
        var earlier = await db.GuardRequests
            .Where(x => x.Kind == GuardRequestKinds.Access && x.State == nameof(GuardRequestState.Pending) && x.RequestedBy == actor && x.Id != replacement.Id)
            .ToListAsync();
        var replaced = new List<GuardRequestEntity>();
        foreach (var entity in earlier)
        {
            var access = ToAccess(entity.ToModel());
            if (access.Users.Count == 1 && Contains(access.Users, actor))
            {
                entity.State = nameof(GuardRequestState.Expired);
                entity.Comment = $"Replaced by {replacement.Number}.";
                entity.ModifiedBy = actor;
                entity.ModifiedDate = now;
                replaced.Add(entity);
            }
        }
        if (replaced.Count == 0)
        {
            return;
        }
        await db.SaveChangesAsync();
        foreach (var entity in replaced)
        {
            await PublishAsync(new GuardRequestStateChangedEvent(entity.ToModel()));
        }
    }

    private static List<string> Normalize(IEnumerable<string> values) =>
        (values ?? []).Where(x => !string.IsNullOrWhiteSpace(x)).Select(x => x.Trim()).Distinct(StringComparer.OrdinalIgnoreCase).ToList();

    public async Task<GuardRequest> RevokeAccessAsync(string id, string actor, string comment)
    {
        var entity = await db.GuardRequests.FirstOrDefaultAsync(x => x.Id == id && x.Kind == GuardRequestKinds.Access)
            ?? throw new InvalidOperationException("Access not found.");
        if (entity.State is not (nameof(GuardRequestState.Approved) or nameof(GuardRequestState.Pending)))
        {
            throw new InvalidOperationException($"{entity.Number} is {entity.State}; only active access or a pending request can be revoked.");
        }
        var now = clock.UtcNow;
        entity.State = nameof(GuardRequestState.Revoked);
        entity.ModifiedBy = actor;
        entity.ModifiedDate = now;
        AddAdminEvent(GuardOperations.AccessChanging, GuardMode.Protect, actor, entity.TargetKey, entity.TargetName,
            $"{actor} revoked {entity.Number}: {entity.Summary}.{CommentSuffix(comment)}", requestId: entity.Id);
        await db.SaveChangesAsync();
        var model = entity.ToModel();
        await PublishAsync(new GuardRequestStateChangedEvent(model));
        return model;
    }

    public async Task<GuardEmergencyResult> EmergencyStopAsync(string actor, string comment)
    {
        var now = clock.UtcNow;
        var open = await db.GuardRequests
            .Where(x => x.Kind == GuardRequestKinds.Access
                && (x.State == nameof(GuardRequestState.Approved) || x.State == nameof(GuardRequestState.Pending)) && x.ExpiresDate > now)
            .ToListAsync();
        var result = new GuardEmergencyResult();
        foreach (var entity in open)
        {
            if (entity.State == nameof(GuardRequestState.Approved))
            {
                entity.State = nameof(GuardRequestState.Revoked);
                result.AccessRevoked++;
            }
            else
            {
                entity.State = nameof(GuardRequestState.Rejected);
                entity.DecidedBy = actor;
                entity.DecidedDate = now;
                result.RequestsRejected++;
            }
            entity.ModifiedBy = actor;
            entity.ModifiedDate = now;
        }
        var config = await settingsStore.ReadAsync();
        AddAdminEvent(GuardOperations.AccessChanging, config.Mode, actor, "guard-emergency", "Emergency stop",
            $"{actor} stopped everything: {result.AccessRevoked} access revoked, {result.RequestsRejected} access requests rejected.{CommentSuffix(comment)}",
            HighSeverity);
        await db.SaveChangesAsync();
        foreach (var entity in open)
        {
            await PublishAsync(new GuardRequestStateChangedEvent(entity.ToModel()));
        }
        return result;
    }

    // ---------- Status and rules ----------

    public async Task<GuardStatus> GetStatusAsync()
    {
        var config = await settingsStore.ReadAsync();
        var now = clock.UtcNow;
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
        var byRule = await db.GuardEvents.AsNoTracking().Where(x => x.CreatedDate >= since && x.RuleId != null)
            .GroupBy(x => x.RuleId).Select(g => new GuardRuleCount { RuleId = g.Key, Count = g.Count() }).ToListAsync();
        var rules = await GetRulesAsync();
        var wouldStop = config.Mode == GuardMode.Protect ? [] : await WouldStopAsync(config, rules, since);
        return new GuardStatus
        {
            Mode = config.Mode,
            Operators = config.Operators,
            TrustedClients = config.TrustedClients,
            ActiveAccess = await ActiveAccessAsync(now, CancellationToken.None),
            Rules = rules,
            PendingRequests = pending.Count,
            LastWeek = lastWeek,
            PendingModeRequest = pending.Where(x => x.Kind == GuardRequestKinds.LowerMode).OrderByDescending(x => x.CreatedDate).FirstOrDefault()?.ToModel(),
            PendingOperatorRequest = pending.Where(x => x.Kind == GuardRequestKinds.Operators).OrderByDescending(x => x.CreatedDate).FirstOrDefault()?.ToModel(),
            LastWeekByRule = byRule,
            WouldStopLastWeek = wouldStop.Sum(x => x.Count),
            WouldStopBy = wouldStop,
        };
    }

    /// <summary>
    /// Changes recorded in Observe in the period that Protect would have stopped: a rule that needs access matched, before
    /// the change, by someone who isn't an operator and not through a trusted client. Grouped by who made them.
    /// </summary>
    private async Task<List<GuardActorCount>> WouldStopAsync(GuardConfig config, IList<GuardRule> rules, DateTime since)
    {
        var accessRules = rules.Where(r => r.Protect == GuardProtect.Access).Select(r => r.Id).ToList();
        if (accessRules.Count == 0)
        {
            return [];
        }
        var notify = nameof(GuardAction.Notify);
        var counts = await db.GuardEvents.AsNoTracking()
            .Where(x => x.CreatedDate >= since && x.Level == (int)GuardMode.Observe && x.Action == notify && !x.AfterTheFact
                && x.Actor != null && x.RuleId != null && accessRules.Contains(x.RuleId))
            .GroupBy(x => new { x.Actor, x.Client })
            .Select(g => new { g.Key.Actor, g.Key.Client, Count = g.Count() })
            .ToListAsync();
        return counts
            .Where(x => !config.IsOperator(x.Actor) && !config.IsTrustedClient(x.Client))
            .GroupBy(x => x.Actor, StringComparer.OrdinalIgnoreCase)
            .Select(g => new GuardActorCount { Actor = g.Key, Count = g.Sum(x => x.Count) })
            .OrderByDescending(x => x.Count).ThenBy(x => x.Actor, StringComparer.OrdinalIgnoreCase)
            .ToList();
    }

    public Task<IList<GuardRule>> GetRulesAsync() => ruleProvider.GetRulesAsync();

    // ---------- Mode ----------

    public Task<GuardStatus> SetModeAsync(GuardModeRequest request, string actor)
    {
        ArgumentNullException.ThrowIfNull(request);
        if (!Enum.IsDefined(request.Mode))
        {
            throw new InvalidOperationException("The guard mode must be Off, Observe or Protect.");
        }
        return SetModeCoreAsync(request, actor);
    }

    private async Task<GuardStatus> SetModeCoreAsync(GuardModeRequest request, string actor)
    {
        var config = await settingsStore.ReadAsync();
        var current = config.Mode;
        if (request.Mode == current)
        {
            return await GetStatusAsync();
        }
        if (current == GuardMode.Protect)
        {
            await RequestLowerAsync(request, actor);
            return await GetStatusAsync();
        }
        if (request.Mode > current)
        {
            await ExpireStaleAsync(GuardRequestKinds.LowerMode, $"The mode was raised to {request.Mode} after this request.", actor);
        }
        await ApplyModeAsync(current, request.Mode, actor, $"{actor} changed the mode.{CommentSuffix(request.Comment)}");
        return await GetStatusAsync();
    }

    private async Task ExpireStaleAsync(string kind, string comment, string actor)
    {
        var now = clock.UtcNow;
        var stale = await db.GuardRequests.Where(x => x.Kind == kind && x.State == nameof(GuardRequestState.Pending)).ToListAsync();
        foreach (var entity in stale)
        {
            entity.State = nameof(GuardRequestState.Expired);
            entity.Comment = comment;
            entity.ModifiedBy = actor;
            entity.ModifiedDate = now;
        }
        await db.SaveChangesAsync();
        foreach (var entity in stale)
        {
            await PublishAsync(new GuardRequestStateChangedEvent(entity.ToModel()));
        }
    }

    private async Task RequestLowerAsync(GuardModeRequest request, string actor)
    {
        var now = clock.UtcNow;
        var pending = await db.GuardRequests.AsNoTracking()
            .Where(x => x.Kind == GuardRequestKinds.LowerMode && x.State == nameof(GuardRequestState.Pending) && x.ExpiresDate > now)
            .OrderByDescending(x => x.CreatedDate).FirstOrDefaultAsync();
        if (pending is not null)
        {
            if (pending.Level == (int)request.Mode && string.Equals(pending.RequestedBy, actor, StringComparison.OrdinalIgnoreCase))
            {
                return;
            }
            throw new InvalidOperationException($"{pending.Number} already asks to leave Protect; approve or reject it first.");
        }
        var model = new GuardRequest
        {
            Id = NewId(),
            Number = await NextNumberAsync(CancellationToken.None),
            Kind = GuardRequestKinds.LowerMode,
            Operation = GuardOperations.ModeChanging,
            Summary = $"Change the guard mode from Protect to {request.Mode}",
            TargetKey = ModeTargetKey,
            TargetName = ModeTargetName,
            RequestedBy = actor,
            State = GuardRequestState.Pending,
            Comment = request.Comment,
            ExpiresDate = now.AddDays(PendingDays),
            Mode = request.Mode,
            CreatedBy = actor,
            CreatedDate = now,
        };
        var entity = new GuardRequestEntity().FromModel(model);
        db.GuardRequests.Add(entity);
        await db.SaveChangesAsync();
        await PublishAsync(new GuardRequestStateChangedEvent(entity.ToModel()));
    }

    /// <summary>Writes the mode and records the change in the audit trail.</summary>
    private async Task ApplyModeAsync(GuardMode from, GuardMode to, string actor, string summary)
    {
        await settingsStore.WriteModeAsync(to);
        AddAdminEvent(GuardOperations.ModeChanging, to, actor, ModeTargetKey, ModeTargetName, $"Guard mode {from} → {to}. {summary}",
            to < from ? HighSeverity : null);
        await db.SaveChangesAsync();
    }

    // ---------- Operators ----------

    public Task<GuardStatus> SetOperatorsAsync(GuardOperatorsRequest request, string actor)
    {
        ArgumentNullException.ThrowIfNull(request);
        return SetOperatorsCoreAsync(request, actor);
    }

    private async Task<GuardStatus> SetOperatorsCoreAsync(GuardOperatorsRequest request, string actor)
    {
        var config = await settingsStore.ReadAsync();
        var current = config.Operators.ToList();
        var remove = Normalize(request.Remove).Where(u => Contains(current, u)).ToList();
        var add = Normalize(request.Add).Where(u => !Contains(current, u) && !Contains(remove, u)).ToList();
        if (remove.Count == 0 && add.Count == 0)
        {
            return await GetStatusAsync();
        }

        if (remove.Count > 0)
        {
            var left = current.Where(u => !Contains(remove, u)).ToList();
            await settingsStore.WriteOperatorsAsync(left);
            await TakeOutOfAccessAsync(remove, actor);
            AddAdminEvent(GuardOperations.OperatorsChanging, config.Mode, actor, OperatorsTargetKey, OperatorsTargetName,
                $"{actor} removed the operators {string.Join(", ", remove)}.{CommentSuffix(request.Comment)}");
            await db.SaveChangesAsync();
        }

        if (add.Count > 0)
        {
            if (config.Mode != GuardMode.Protect)
            {
                // outside Protect operators protect nothing yet, so a second person adds nothing; in Protect they always
                // wait for one, even when the list is empty (removing everyone first must not open a way around that)
                var operators = (await settingsStore.ReadAsync()).Operators.Concat(add).ToList();
                await settingsStore.WriteOperatorsAsync(operators);
                await ExpireCoveredOperatorRequestsAsync(operators, actor);
                AddAdminEvent(GuardOperations.OperatorsChanging, config.Mode, actor, OperatorsTargetKey, OperatorsTargetName,
                    $"{actor} added the operators {string.Join(", ", add)}.{CommentSuffix(request.Comment)}");
                await db.SaveChangesAsync();
            }
            else
            {
                await RequestOperatorsAsync(add, request.Comment, actor);
            }
        }
        return await GetStatusAsync();
    }

    /// <summary>Pending requests to add people who are all operators by now have nothing left to do.</summary>
    private async Task ExpireCoveredOperatorRequestsAsync(IList<string> operators, string actor)
    {
        var now = clock.UtcNow;
        var pending = await db.GuardRequests
            .Where(x => x.Kind == GuardRequestKinds.Operators && x.State == nameof(GuardRequestState.Pending))
            .ToListAsync();
        foreach (var entity in pending)
        {
            var add = Strings(entity.ToModel().New ?? new Dictionary<string, object>(), GuardRequestKeys.Add);
            if (add.All(u => Contains(operators, u)))
            {
                entity.State = nameof(GuardRequestState.Expired);
                entity.Comment = "These people are operators already.";
                entity.ModifiedBy = actor;
                entity.ModifiedDate = now;
            }
        }
    }

    /// <summary>Removed operators lose their access: they are taken out of it, and access left with nobody is revoked.</summary>
    private async Task TakeOutOfAccessAsync(IList<string> removed, string actor)
    {
        var now = clock.UtcNow;
        var open = await db.GuardRequests
            .Where(x => x.Kind == GuardRequestKinds.Access
                && (x.State == nameof(GuardRequestState.Approved) || x.State == nameof(GuardRequestState.Pending)))
            .ToListAsync();
        foreach (var entity in open)
        {
            var model = entity.ToModel();
            var users = Strings(model.New ?? new Dictionary<string, object>(), GuardRequestKeys.Users);
            if (!users.Any(u => Contains(removed, u)))
            {
                continue;
            }
            var left = users.Where(u => !Contains(removed, u)).ToList();
            if (left.Count == 0)
            {
                entity.State = nameof(GuardRequestState.Revoked);
            }
            else
            {
                model.New[GuardRequestKeys.Users] = left;
                entity.NewJson = Json.Write(model.New);
                entity.TargetKey = GuardColumns.Truncate(string.Join(",", left), GuardColumns.Name);
            }
            entity.ModifiedBy = actor;
            entity.ModifiedDate = now;
        }
    }

    private async Task RequestOperatorsAsync(IList<string> add, string comment, string actor)
    {
        var now = clock.UtcNow;
        var pending = await db.GuardRequests.AsNoTracking()
            .Where(x => x.Kind == GuardRequestKinds.Operators && x.State == nameof(GuardRequestState.Pending) && x.ExpiresDate > now)
            .FirstOrDefaultAsync();
        if (pending is not null)
        {
            throw new InvalidOperationException($"{pending.Number} already asks to add operators; approve or reject it first.");
        }
        var model = new GuardRequest
        {
            Id = NewId(),
            Number = await NextNumberAsync(CancellationToken.None),
            Kind = GuardRequestKinds.Operators,
            Operation = GuardOperations.OperatorsChanging,
            Summary = GuardColumns.Truncate($"Add the operators {string.Join(", ", add)}", GuardColumns.Summary),
            TargetKey = OperatorsTargetKey,
            TargetName = OperatorsTargetName,
            RequestedBy = actor,
            State = GuardRequestState.Pending,
            Comment = comment,
            ExpiresDate = now.AddDays(PendingDays),
            New = new Dictionary<string, object> { [GuardRequestKeys.Add] = add.ToList() },
            CreatedBy = actor,
            CreatedDate = now,
        };
        var entity = new GuardRequestEntity().FromModel(model);
        db.GuardRequests.Add(entity);
        await db.SaveChangesAsync();
        await PublishAsync(new GuardRequestStateChangedEvent(entity.ToModel()));
    }

    /// <summary>One more than the highest number given so far (GR-0001, GR-0002, ...).</summary>
    private async Task<string> NextNumberAsync(CancellationToken cancellationToken)
    {
        var numbers = await db.GuardRequests.AsNoTracking().Where(x => x.Number.StartsWith(NumberPrefix)).Select(x => x.Number).ToListAsync(cancellationToken);
        // requests added in this unit of work and not saved yet count too
        numbers.AddRange(db.GuardRequests.Local.Select(x => x.Number).Where(n => n?.StartsWith(NumberPrefix, StringComparison.Ordinal) == true));
        var max = numbers
            .Select(n => int.TryParse(n.AsSpan(NumberPrefix.Length), NumberStyles.None, CultureInfo.InvariantCulture, out var v) ? v : 0)
            .DefaultIfEmpty(0)
            .Max();
        return $"{NumberPrefix}{max + 1:0000}";
    }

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
        var note = $"{approver} approved {entity.Number} of {entity.RequestedBy}.{CommentSuffix(comment)}";
        var config = await settingsStore.ReadAsync();
        switch (entity.Kind)
        {
            case GuardRequestKinds.LowerMode:
                entity.UsedDate = now;
                entity.ExpiresDate = null;
                await db.SaveChangesAsync();
                await ApplyModeAsync(config.Mode, (GuardMode)(entity.Level ?? (int)GuardMode.Observe), approver, note);
                break;
            case GuardRequestKinds.Operators:
                var add = Strings(entity.ToModel().New ?? new Dictionary<string, object>(), GuardRequestKeys.Add);
                entity.UsedDate = now;
                entity.ExpiresDate = null;
                await settingsStore.WriteOperatorsAsync(config.Operators.Concat(add));
                AddAdminEvent(GuardOperations.OperatorsChanging, config.Mode, approver, OperatorsTargetKey, OperatorsTargetName,
                    $"Operators added: {string.Join(", ", add)}. {note}", requestId: entity.Id);
                await db.SaveChangesAsync();
                break;
            case GuardRequestKinds.Access:
                var access = ToAccess(entity.ToModel());
                entity.ExpiresDate = now.AddHours(Math.Clamp(access.Hours, 1, GuardSettings.MaxAccessHours));
                AddAdminEvent(GuardOperations.AccessChanging, config.Mode, approver, entity.TargetKey, entity.TargetName,
                    $"{entity.Summary}, until {GuardMessages.Format(entity.ExpiresDate.Value)}. {note}", requestId: entity.Id);
                await db.SaveChangesAsync();
                break;
            default:
                await db.SaveChangesAsync();
                break;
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

    public async Task<GuardRequest> WithdrawAsync(string requestId, string actor, string comment)
    {
        var entity = await db.GuardRequests.FirstOrDefaultAsync(x => x.Id == requestId)
            ?? throw new InvalidOperationException("Guard request not found.");
        if (entity.State != nameof(GuardRequestState.Pending))
        {
            throw new InvalidOperationException($"{entity.Number} is {entity.State}; only a pending request can be withdrawn.");
        }
        if (!string.Equals(entity.RequestedBy, actor, StringComparison.OrdinalIgnoreCase))
        {
            throw new InvalidOperationException($"{entity.Number} was requested by {entity.RequestedBy}; only they can withdraw it.");
        }
        var now = clock.UtcNow;
        entity.State = nameof(GuardRequestState.Revoked);
        entity.DecidedBy = actor;
        entity.DecidedDate = now;
        entity.Comment = GuardColumns.Truncate(string.IsNullOrWhiteSpace(comment) ? "Withdrawn by the requester." : comment.Trim(), GuardColumns.Comment);
        entity.ModifiedBy = actor;
        entity.ModifiedDate = now;
        await db.SaveChangesAsync();
        var model = entity.ToModel();
        await PublishAsync(new GuardRequestStateChangedEvent(model));
        return model;
    }

    /// <summary>
    /// The request, if it is pending, not expired and decided by another person than the requester and than the people
    /// it gives access to or makes operators.
    /// </summary>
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
            throw new InvalidOperationException($"{entity.Number} has expired; ask again.");
        }
        if (string.IsNullOrEmpty(decider) || string.Equals(entity.RequestedBy, decider, StringComparison.OrdinalIgnoreCase))
        {
            throw new InvalidOperationException($"{entity.Number} was requested by you; another person must decide on it.");
        }
        var values = entity.ToModel().New ?? new Dictionary<string, object>();
        if ((entity.Kind == GuardRequestKinds.Access && Contains(Strings(values, GuardRequestKeys.Users), decider))
            || (entity.Kind == GuardRequestKinds.Operators && Contains(Strings(values, GuardRequestKeys.Add), decider)))
        {
            throw new InvalidOperationException($"{entity.Number} is about you; another person must decide on it.");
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

    public async Task ExpireAsync()
    {
        var now = clock.UtcNow;
        var expired = await db.GuardRequests
            .Where(x => x.ExpiresDate != null && x.ExpiresDate <= now
                && (x.State == nameof(GuardRequestState.Pending) || (x.State == nameof(GuardRequestState.Approved) && x.Kind == GuardRequestKinds.Access)))
            .ToListAsync();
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

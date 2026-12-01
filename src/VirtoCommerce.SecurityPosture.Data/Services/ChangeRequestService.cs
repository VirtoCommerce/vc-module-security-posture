using System;
using System.Collections.Generic;
using System.Linq;
using System.Threading.Tasks;
using Microsoft.AspNetCore.Identity;
using Microsoft.EntityFrameworkCore;
using Microsoft.Extensions.DependencyInjection;
using Microsoft.Extensions.Logging;
using VirtoCommerce.Platform.Core.Common;
using VirtoCommerce.Platform.Core.Events;
using VirtoCommerce.Platform.Core.Security;
using VirtoCommerce.Platform.Core.Settings;
using VirtoCommerce.SecurityPosture.Core.Events;
using VirtoCommerce.SecurityPosture.Core.Models;
using VirtoCommerce.SecurityPosture.Core.Services;
using VirtoCommerce.SecurityPosture.Data.Models;
using VirtoCommerce.SecurityPosture.Data.Repositories;

namespace VirtoCommerce.SecurityPosture.Data.Services;

/// <summary>Fixes with four-eyes approval: preview, approve, apply with a precondition, verify, roll back.</summary>
public class ChangeRequestService( // NOSONAR: DI primary constructor; each dependency is used and they don't group naturally
    SecurityPostureDbContext db,
    IControlRegistry controlRegistry,
    IServiceProvider services,
    ISettingsManager settingsManager,
    IEmulatorService emulator,
    IEventPublisher eventPublisher,
    ISecurityPostureClock clock,
    ILogger<ChangeRequestService> logger) : IChangeRequestService
{
    /// <summary>How many times a request whose number clashes takes the next free number.</summary>
    private const int MaxRenumberAttempts = 5;

    public async Task<ChangeRequest> PreviewAsync(string findingId)
    {
        var finding = (await db.Findings.AsNoTracking().FirstOrDefaultAsync(x => x.Id == findingId))?.ToModel(new Finding())
            ?? throw new InvalidOperationException("Finding not found.");
        EnsureFixable(finding);
        var control = await controlRegistry.GetControlAsync(finding.ControlId)
            ?? throw new InvalidOperationException($"Control {finding.ControlId} is not active.");
        var action = GetAutomaticAction(control);
        var change = new ChangeRequest
        {
            FindingId = finding.Id, ControlId = control.Id, Title = control.Title, ActionType = action.Type, Risk = control.Remediation.Risk,
            ScoreGain = ScoreCalculator.Points(finding.Severity), State = ChangeState.PendingApproval,
        };
        await DescribeTargetAsync(change, action, finding);
        return change;
    }

    private static void EnsureFixable(Finding finding)
    {
        // An imported finding's control id, asset key and asset name come from the caller: never drive an automatic change with them.
        if (FindingService.IsImported(finding.Fingerprint))
        {
            throw new InvalidOperationException("Imported findings have no automatic fix; follow the guidance.");
        }
        if (finding.State is not (FindingState.Open or FindingState.InProgress or FindingState.Regressed))
        {
            throw new InvalidOperationException($"The finding is {finding.State}; a fix can be requested only for an open, in-progress or regressed finding.");
        }
    }

    private static RemediationAction GetAutomaticAction(Control control)
    {
        var action = control.Remediation?.Action;
        if (control.Remediation?.GetKind() != RemediationKind.Automatic || action is null)
        {
            throw new InvalidOperationException("This finding has no automatic fix; follow the guidance instead.");
        }
        return action;
    }

    /// <summary>Fills what the change touches: the target, its value before and after, and who is affected.</summary>
    private async Task DescribeTargetAsync(ChangeRequest change, RemediationAction action, Finding finding)
    {
        var simulated = !string.IsNullOrEmpty(finding.ScenarioId);
        switch (action.Type)
        {
            case "setSetting":
                change.TargetName = action.Name;
                change.BeforeValue = simulated ? EmulatedValue(finding, action.Name) : await ReadSettingAsync(action.Name, null, null);
                change.AfterValue = Convert.ToString(action.Value);
                change.BlastRadius = "Global setting: applies to every user and store.";
                break;
            case "setObjectSetting":
                change.TargetName = action.Name;
                change.TargetObjectType = action.ObjectType;
                change.TargetObjectId = finding.AssetKey;
                change.BeforeValue = simulated ? EmulatedValue(finding, action.Name) : await ReadSettingAsync(action.Name, action.ObjectType, finding.AssetKey);
                change.AfterValue = Convert.ToString(action.Value);
                change.BlastRadius = $"{action.ObjectType} {finding.AssetName} only.";
                break;
            case "deactivateApiKey":
                change.TargetName = "API key";
                change.TargetObjectType = "ApiKey";
                change.TargetObjectId = finding.AssetKey;
                change.BeforeValue = "Active";
                change.AfterValue = "Inactive";
                change.BlastRadius = $"Integrations that use {finding.AssetName} stop working until they get a new key.";
                break;
            case "lockUser":
                change.TargetName = "User";
                change.TargetObjectType = "User";
                change.TargetObjectId = finding.AssetKey;
                change.BeforeValue = "Can sign in";
                change.AfterValue = "Locked";
                change.BlastRadius = $"{finding.AssetName} can't sign in until unlocked.";
                break;
            default:
                throw new InvalidOperationException($"Action {action.Type} is not supported.");
        }
    }

    public async Task<ChangeRequest> ProposeAsync(ChangeProposal proposal, string requester, string via)
    {
        var pending = await db.ChangeRequests.AsNoTracking()
            .FirstOrDefaultAsync(x => x.FindingId == proposal.FindingId && x.State == nameof(ChangeState.PendingApproval));
        if (pending is not null)
        {
            return pending.ToModel();
        }
        var change = await PreviewAsync(proposal.FindingId);
        var now = clock.UtcNow;
        change.Id = Guid.NewGuid().ToString("N");
        change.Number = FormatNumber(await NextNumberAsync());
        change.RequestedBy = requester;
        change.RequestedVia = via ?? "Backoffice";
        change.Reason = proposal.Reason;
        change.IdempotencyKey = $"{proposal.FindingId}|{change.ActionType}|{change.AfterValue}";
        change.CreatedBy = requester;
        change.CreatedDate = now;
        var entity = new ChangeRequestEntity().FromModel(change);
        db.ChangeRequests.Add(entity);

        var finding = await db.Findings.FirstAsync(x => x.Id == proposal.FindingId);
        var from = finding.State;
        finding.State = nameof(FindingState.FixProposed);
        var proposed = AddEvent(finding.Id, "FixProposed", from, finding.State, requester, via, $"{change.Number}: {change.TargetName} {change.BeforeValue} → {change.AfterValue}");
        await db.SaveChangesAsync();
        await EnsureUniqueNumberAsync(entity, proposed);
        change.Number = entity.Number;
        await eventPublisher.Publish(new ChangeRequestStateChangedEvent(change));
        return change;
    }

    private static string FormatNumber(int number) => $"CR-{number:0000}";

    /// <summary>
    /// One more than the highest number given so far. Counting rows repeated numbers once rows were removed (an emulator reset)
    /// and when two requests arrived together.
    /// </summary>
    private async Task<int> NextNumberAsync()
    {
        var numbers = await db.ChangeRequests.AsNoTracking().Where(x => x.Number.StartsWith("CR-")).Select(x => x.Number).ToListAsync();
        var max = numbers.Select(n => int.TryParse(n.AsSpan(3), System.Globalization.NumberStyles.None, System.Globalization.CultureInfo.InvariantCulture, out var v) ? v : 0)
            .DefaultIfEmpty(0).Max();
        return max + 1;
    }

    /// <summary>
    /// The number column has no unique index, so two requests saved at the same moment can take the same number. The request
    /// with the higher id gives way and takes the next free number; the history line that names it follows.
    /// </summary>
    private async Task EnsureUniqueNumberAsync(ChangeRequestEntity entity, FindingEventEntity proposedEvent)
    {
        for (var attempt = 0; attempt < MaxRenumberAttempts; attempt++)
        {
            var number = entity.Number;
            var id = entity.Id;
            var clash = await db.ChangeRequests.AsNoTracking().AnyAsync(x => x.Number == number && x.Id != id && string.Compare(x.Id, id) < 0);
            if (!clash)
            {
                return;
            }
            var renumbered = FormatNumber(await NextNumberAsync());
            proposedEvent.Comment = proposedEvent.Comment?.Replace(number, renumbered);
            entity.Number = renumbered;
            await db.SaveChangesAsync();
        }
    }

    public async Task<ChangeRequest> ApproveAsync(string id, string approver, string comment)
    {
        var entity = await db.ChangeRequests.FirstOrDefaultAsync(x => x.Id == id) ?? throw new InvalidOperationException("Change request not found.");
        if (entity.State != nameof(ChangeState.PendingApproval))
        {
            throw new InvalidOperationException($"{entity.Number} is {entity.State}; only a pending change can be approved.");
        }
        if (string.Equals(entity.RequestedBy, approver, StringComparison.OrdinalIgnoreCase))
        {
            throw new InvalidOperationException($"{entity.Number} was requested by you; another person must approve it.");
        }
        var finding = await db.Findings.FirstAsync(x => x.Id == entity.FindingId);
        var now = clock.UtcNow;
        entity.ApprovedBy = approver;
        entity.DecidedDate = now;
        entity.ModifiedBy = approver;
        entity.ModifiedDate = now;

        try
        {
            if (!string.IsNullOrEmpty(finding.ScenarioId))
            {
                emulator.MarkFixed(finding.ScenarioId, finding.ControlId, finding.AssetKey);
            }
            else
            {
                await ApplyAsync(entity);
            }
            entity.State = nameof(ChangeState.Applied);
            entity.AppliedDate = now;
            var from = finding.State;
            finding.State = nameof(FindingState.Fixed);
            AddEvent(finding.Id, "FixApplied", from, finding.State, approver, null, $"{entity.Number} approved and applied." + (string.IsNullOrEmpty(comment) ? "" : " " + comment));
        }
        catch (Exception ex)
        {
            entity.State = nameof(ChangeState.Failed);
            entity.Error = ex.Message;
            AddEvent(finding.Id, "FixFailed", finding.State, finding.State, approver, null, $"{entity.Number} failed: {ex.Message}");
        }
        await db.SaveChangesAsync();

        // Verify with a targeted re-check (a full assessment is cheap enough and keeps one code path). The change is applied
        // and stored already: a verification that fails is logged and the change stays Applied; the next assessment verifies it.
        if (entity.State == nameof(ChangeState.Applied) && await TryVerifyAsync($"change:{entity.Id}", approver))
        {
            // a failed run clears the shared change tracker: work on a tracked copy
            var tracked = await db.ChangeRequests.FirstAsync(x => x.Id == entity.Id);
            var refreshed = await db.Findings.AsNoTracking().FirstAsync(x => x.Id == tracked.FindingId);
            if (refreshed.State == nameof(FindingState.Resolved))
            {
                tracked.State = nameof(ChangeState.Verified);
                await db.SaveChangesAsync();
            }
            entity = tracked;
        }
        var model = entity.ToModel();
        await eventPublisher.Publish(new ChangeRequestStateChangedEvent(model));
        return model;
    }

    public async Task<ChangeRequest> RejectAsync(string id, string approver, string comment)
    {
        var entity = await db.ChangeRequests.FirstOrDefaultAsync(x => x.Id == id) ?? throw new InvalidOperationException("Change request not found.");
        if (entity.State != nameof(ChangeState.PendingApproval))
        {
            throw new InvalidOperationException($"{entity.Number} is {entity.State}; only a pending change can be rejected.");
        }
        entity.State = nameof(ChangeState.Rejected);
        entity.ApprovedBy = approver;
        entity.DecidedDate = clock.UtcNow;
        entity.Reason = string.IsNullOrEmpty(comment) ? entity.Reason : comment;
        var finding = await db.Findings.FirstAsync(x => x.Id == entity.FindingId);
        if (finding.State == nameof(FindingState.FixProposed))
        {
            finding.State = nameof(FindingState.InProgress);
        }
        AddEvent(finding.Id, "FixRejected", nameof(FindingState.FixProposed), finding.State, approver, null, $"{entity.Number} rejected" + (string.IsNullOrEmpty(comment) ? "." : $": {comment}"));
        await db.SaveChangesAsync();
        var model = entity.ToModel();
        await eventPublisher.Publish(new ChangeRequestStateChangedEvent(model));
        return model;
    }

    public async Task<ChangeRequest> RollbackAsync(string id, string actor)
    {
        var entity = await db.ChangeRequests.FirstOrDefaultAsync(x => x.Id == id) ?? throw new InvalidOperationException("Change request not found.");
        if (entity.State is not (nameof(ChangeState.Applied) or nameof(ChangeState.Verified)))
        {
            throw new InvalidOperationException($"{entity.Number} is {entity.State}; only an applied change can be rolled back.");
        }
        var finding = await db.Findings.FirstAsync(x => x.Id == entity.FindingId);
        if (!string.IsNullOrEmpty(finding.ScenarioId))
        {
            emulator.UnmarkFixed(finding.ScenarioId, finding.ControlId, finding.AssetKey);
        }
        else
        {
            // Restore only what this change set: if someone changed the value since, the rollback would overwrite their change.
            await EnsureStillAsAppliedAsync(entity);
            await RevertAsync(entity);
        }
        entity.State = nameof(ChangeState.RolledBack);
        entity.ModifiedBy = actor;
        entity.ModifiedDate = clock.UtcNow;
        AddEvent(finding.Id, "FixRolledBack", finding.State, finding.State, actor, null, $"{entity.Number} rolled back to {entity.BeforeValue}.");
        await db.SaveChangesAsync();
        var model = entity.ToModel();
        await TryVerifyAsync($"rollback:{entity.Id}", actor);
        await eventPublisher.Publish(new ChangeRequestStateChangedEvent(model));
        return model;
    }

    /// <summary>Runs the verifying assessment; a failure is logged, never thrown: the change itself is stored already.</summary>
    private async Task<bool> TryVerifyAsync(string triggerKey, string userName)
    {
        try
        {
            await services.GetRequiredService<IAssessmentService>().RunAsync(AssessmentTriggers.Change, triggerKey, userName);
            return true;
        }
        catch (Exception ex)
        {
            logger.LogError(ex, "Security Posture: the assessment that verifies {TriggerKey} failed", triggerKey);
            db.ChangeTracker.Clear();
            return false;
        }
    }

    /// <summary>The target still holds the value this change set; otherwise someone changed it since, and the rollback is refused.</summary>
    private async Task EnsureStillAsAppliedAsync(ChangeRequestEntity change)
    {
        switch (change.ActionType)
        {
            case "setSetting":
            case "setObjectSetting":
                {
                    var current = await ReadSettingAsync(change.TargetName, change.TargetObjectType, change.TargetObjectId);
                    if (!string.Equals(current, change.AfterValue, StringComparison.OrdinalIgnoreCase))
                    {
                        throw new InvalidOperationException($"The setting has changed since {change.Number} was applied; rollback would overwrite that change.");
                    }
                    break;
                }
            case "deactivateApiKey":
                await EnsureApiKeyStillInactiveAsync(change);
                break;
            case "lockUser":
                await EnsureUserStillLockedAsync(change);
                break;
            default:
                throw new InvalidOperationException($"Action {change.ActionType} is not supported.");
        }
    }

    private async Task EnsureApiKeyStillInactiveAsync(ChangeRequestEntity change)
    {
        using var scope = services.CreateScope();
        var keys = scope.ServiceProvider.GetRequiredService<IUserApiKeyService>();
        var key = await keys.GetApiKeyByIdAsync(change.TargetObjectId) ?? throw new InvalidOperationException("API key not found.");
        if (key.IsActive)
        {
            throw new InvalidOperationException($"The API key was activated again after {change.Number} was applied; rollback would overwrite that change.");
        }
    }

    private async Task EnsureUserStillLockedAsync(ChangeRequestEntity change)
    {
        using var scope = services.CreateScope();
        var userManager = scope.ServiceProvider.GetRequiredService<UserManager<ApplicationUser>>();
        var user = await userManager.FindByIdAsync(change.TargetObjectId) ?? throw new InvalidOperationException("User not found.");
        // locked until the time this change set (the end of time; stores may round it) or later
        if (!IsLockedByChange(user))
        {
            throw new InvalidOperationException($"The user was unlocked after {change.Number} was applied; rollback would overwrite that change.");
        }
    }

    private static bool IsLockedByChange(ApplicationUser user) =>
        user.LockoutEnabled && user.LockoutEnd is { } end && end >= _lockedUntil.AddDays(-1);

    private static readonly DateTimeOffset _lockedUntil = DateTimeOffset.MaxValue;

    private static void EnsureSucceeded(IdentityResult result, string what)
    {
        if (!result.Succeeded)
        {
            throw new InvalidOperationException($"{what} failed: {string.Join("; ", result.Errors.Select(e => e.Description))}");
        }
    }

    public async Task<ChangeRequest> GetAsync(string id) => (await db.ChangeRequests.AsNoTracking().FirstOrDefaultAsync(x => x.Id == id))?.ToModel();

    public async Task<GenericSearchResult<ChangeRequest>> SearchAsync(ChangeRequestSearchCriteria criteria)
    {
        var query = db.ChangeRequests.AsNoTracking();
        if (criteria.States is { Count: > 0 })
        {
            var states = criteria.States.Select(s => s.ToString()).ToList();
            query = query.Where(x => states.Contains(x.State));
        }
        if (!string.IsNullOrEmpty(criteria.FindingId))
        {
            query = query.Where(x => x.FindingId == criteria.FindingId);
        }
        var total = await query.CountAsync();
        var items = await query.OrderBy(x => x.State == nameof(ChangeState.PendingApproval) ? 0 : 1).ThenByDescending(x => x.CreatedDate)
            .Skip(criteria.Skip).Take(criteria.Take).ToListAsync();
        return new GenericSearchResult<ChangeRequest> { TotalCount = total, Results = items.Select(x => x.ToModel()).ToList() };
    }

    /// <summary>The value the emulated facts give the setting, taken from the finding's evidence.</summary>
    private static string EmulatedValue(Finding finding, string settingName)
    {
        var match = finding.Evidence?.FirstOrDefault(kv => kv.Key.EndsWith("." + settingName, StringComparison.OrdinalIgnoreCase));
        return match?.Value is { } value ? Convert.ToString(value, System.Globalization.CultureInfo.InvariantCulture) : "(emulated)";
    }

    private async Task<string> ReadSettingAsync(string name, string objectType, string objectId)
    {
        var setting = objectType is null
            ? await settingsManager.GetObjectSettingAsync(name)
            : await settingsManager.GetObjectSettingAsync(name, objectType, objectId);
        return Convert.ToString(setting.Value ?? setting.DefaultValue);
    }

    private async Task ApplyAsync(ChangeRequestEntity change)
    {
        switch (change.ActionType)
        {
            case "setSetting":
            case "setObjectSetting":
                {
                    var current = await ReadSettingAsync(change.TargetName, change.TargetObjectType, change.TargetObjectId);
                    if (!string.Equals(current, change.BeforeValue, StringComparison.OrdinalIgnoreCase))
                    {
                        throw new InvalidOperationException($"{change.TargetName} changed to '{current}' after the request; nothing was overwritten. Request the fix again.");
                    }
                    await WriteSettingAsync(change.TargetName, change.TargetObjectType, change.TargetObjectId, change.AfterValue);
                    break;
                }
            case "deactivateApiKey":
                await SetApiKeyActiveAsync(change.TargetObjectId, false);
                break;
            case "lockUser":
                {
                    using var scope = services.CreateScope();
                    var userManager = scope.ServiceProvider.GetRequiredService<UserManager<ApplicationUser>>();
                    var user = await userManager.FindByIdAsync(change.TargetObjectId) ?? throw new InvalidOperationException("User not found.");
                    // a lockout end date does nothing while lockout is off for the account
                    EnsureSucceeded(await userManager.SetLockoutEnabledAsync(user, true), "Turning on lockout");
                    EnsureSucceeded(await userManager.SetLockoutEndDateAsync(user, _lockedUntil), "Locking the user");
                    // a new security stamp ends the sessions and tokens the user has now
                    EnsureSucceeded(await userManager.UpdateSecurityStampAsync(user), "Signing the user out");
                    break;
                }
            default:
                throw new InvalidOperationException($"Action {change.ActionType} is not supported.");
        }
    }

    private async Task RevertAsync(ChangeRequestEntity change)
    {
        switch (change.ActionType)
        {
            case "setSetting":
            case "setObjectSetting":
                await WriteSettingAsync(change.TargetName, change.TargetObjectType, change.TargetObjectId, change.BeforeValue);
                break;
            case "deactivateApiKey":
                await SetApiKeyActiveAsync(change.TargetObjectId, true);
                break;
            case "lockUser":
                {
                    using var scope = services.CreateScope();
                    var userManager = scope.ServiceProvider.GetRequiredService<UserManager<ApplicationUser>>();
                    var user = await userManager.FindByIdAsync(change.TargetObjectId) ?? throw new InvalidOperationException("User not found.");
                    EnsureSucceeded(await userManager.SetLockoutEndDateAsync(user, null), "Unlocking the user");
                    break;
                }
        }
    }

    private async Task WriteSettingAsync(string name, string objectType, string objectId, string value)
    {
        var setting = objectType is null
            ? await settingsManager.GetObjectSettingAsync(name)
            : await settingsManager.GetObjectSettingAsync(name, objectType, objectId);
        setting.Value = setting.ValueType switch
        {
            SettingValueType.Boolean => bool.Parse(value),
            SettingValueType.Integer or SettingValueType.PositiveInteger => int.Parse(value),
            SettingValueType.Decimal => decimal.Parse(value),
            _ => value,
        };
        await settingsManager.SaveObjectSettingsAsync([setting]);
    }

    private async Task SetApiKeyActiveAsync(string id, bool active)
    {
        using var scope = services.CreateScope();
        var keys = scope.ServiceProvider.GetRequiredService<IUserApiKeyService>();
        var key = await keys.GetApiKeyByIdAsync(id) ?? throw new InvalidOperationException("API key not found.");
        key.IsActive = active;
        await keys.SaveApiKeysAsync([key]);
    }

    private FindingEventEntity AddEvent(string findingId, string type, string from, string to, string actor, string via, string comment)
    {
        var entity = new FindingEventEntity
        {
            Id = Guid.NewGuid().ToString("N"), FindingId = findingId, Type = type, FromState = from, ToState = to, Actor = actor,
            ActorType = via?.StartsWith("MCP", StringComparison.OrdinalIgnoreCase) == true ? nameof(ActorType.Agent) : nameof(ActorType.User),
            Client = via, Comment = comment, CreatedDate = clock.UtcNow,
        };
        db.FindingEvents.Add(entity);
        return entity;
    }
}

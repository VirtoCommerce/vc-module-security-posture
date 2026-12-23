using System;
using System.Collections.Generic;
using System.IO;
using System.Linq;
using System.Reflection;
using System.Security.Cryptography;
using System.Text;
using System.Threading;
using System.Threading.Tasks;
using Microsoft.AspNetCore.DataProtection;
using Microsoft.EntityFrameworkCore;
using Microsoft.Extensions.Configuration;
using Microsoft.Extensions.DependencyInjection;
using Microsoft.Extensions.Logging;
using VirtoCommerce.Platform.Core.Events;
using VirtoCommerce.SecurityPosture.Core.Events;
using VirtoCommerce.SecurityPosture.Core.Models;
using VirtoCommerce.SecurityPosture.Core.Services;
using VirtoCommerce.SecurityPosture.Data.Models;
using VirtoCommerce.SecurityPosture.Data.Repositories;
using VirtoCommerce.SecurityPosture.Data.Sources;

namespace VirtoCommerce.SecurityPosture.Data.Services;

public class RuleSourceService(
    SecurityPostureDbContext db,
    IControlRegistry controlRegistry,
    IDataProtectionProvider dataProtection,
    IServiceProvider services,
    IEventPublisher eventPublisher,
    ISecurityPostureClock clock,
    ILogger<RuleSourceService> logger) : IRuleSourceService
{
    public const string BuiltinSourceId = "builtin";
    public const string CustomSourceId = "custom";
    public const string OsvSourceId = "osv";
    public const string KevSourceId = "cisa-kev";
    public const string CustomPackId = "custom-rules";
    private const string ProtectorPurpose = "VirtoCommerce.SecurityPosture.RuleSourceToken";
    private const string SystemActor = "Security Posture";
    public const string NeedsTokenStatus = "Needs a token: enter the SAS URL Virto Commerce gave you (Edit), or set SecurityPosture:Feeds:PrivateSasToken.";
    public const string NeedsAddressStatus = "Needs the feed address: the token is only a query string. Enter the whole SAS URL Virto Commerce gave you (Edit), or set SecurityPosture:Feeds:PrivateUrl.";
    // owner/repository
    private const int GitHubLocationParts = 2;
    // default priorities of the system sources: a higher one wins when two sources define the same control
    private const int BuiltinPriority = 100;
    private const int CustomPriority = 200;
    private const int OsvPriority = 300;
    private const int KevPriority = 310;
    private const int VirtoPublicPriority = 250;
    private const int VirtoPrivatePriority = 260;
    // the length of the LastStatus column
    private const int MaxStatusLength = 2000;
    private const int MaxPackVersionsListed = 200;
    private const int MaxAdvisoriesListed = 500;
    // the length of the advisory Id column, and the hash that replaces the tail of a longer key
    private const int MaxAdvisoryKeyLength = 128;
    private const int AdvisoryKeyHashLength = 16;
    private const int AdvisoryLookupBatch = 500;
    // major.minor.patch
    private const int SemVerParts = 3;
    private const int PatchIndex = 2;

    private IDataProtector Protector => dataProtection.CreateProtector(ProtectorPurpose);

    private IConfiguration Configuration => services.GetService<IConfiguration>();

    public async Task<IList<RuleSource>> GetSourcesAsync()
    {
        var items = await db.RuleSources.AsNoTracking().OrderByDescending(x => x.Priority).ThenBy(x => x.Name).ToListAsync();
        return items.Select(ToModel).ToList();
    }

    /// <summary>
    /// The source as the API returns it. A SAS token from the configuration counts as the private feed's token, so
    /// every answer (list, save, check) says the same; the token's value is never returned.
    /// </summary>
    private RuleSource ToModel(RuleSourceEntity entity)
    {
        var model = entity.ToModel();
        if (model.Id == VirtoFeeds.PrivateSourceId && !model.HasToken)
        {
            model.HasToken = VirtoFeeds.PrivateSasToken(Configuration) is not null;
        }
        return model;
    }

    public async Task<RuleSource> SaveSourceAsync(RuleSource source, string actor)
    {
        ValidateSource(source);
        var entity = source.Id is null ? null : await db.RuleSources.FirstOrDefaultAsync(x => x.Id == source.Id);
        if (entity is null)
        {
            // the ids of the module's own sources mean something on start (the legacy one is moved to the public feed):
            // a new source can't take one
            if (IsReservedId(source.Id))
            {
                throw new InvalidOperationException($"The id {source.Id} is reserved for the module's own sources. Leave the id empty.");
            }
            entity = new RuleSourceEntity { Id = source.Id ?? Guid.NewGuid().ToString("N"), CreatedBy = actor, CreatedDate = clock.UtcNow };
            db.RuleSources.Add(entity);
        }
        else if (entity.IsSystem && entity.Kind == nameof(RuleSourceKind.Builtin))
        {
            throw new InvalidOperationException("The built-in source can't be changed.");
        }
        else if (entity.IsSystem && entity.Kind != source.Kind.ToString())
        {
            throw new InvalidOperationException("A system source keeps its kind.");
        }
        // Virto's private feed is turned on by entering the customer's SAS token, without a second step
        var hadToken = entity.ProtectedToken is not null;
        ApplySource(entity, source, actor);
        if (entity.Id == VirtoFeeds.PrivateSourceId && !hadToken && entity.ProtectedToken is not null)
        {
            entity.Enabled = true;
        }
        await db.SaveChangesAsync();
        return ToModel(entity);
    }

    /// <summary>Ids of the module's own sources, past and present, that no person-made source may take.</summary>
    internal static bool IsReservedId(string id) =>
        !string.IsNullOrEmpty(id)
        && (id.StartsWith("virto-", StringComparison.OrdinalIgnoreCase)
            || id.Equals(BuiltinSourceId, StringComparison.OrdinalIgnoreCase)
            || id.Equals(CustomSourceId, StringComparison.OrdinalIgnoreCase)
            || id.Equals(OsvSourceId, StringComparison.OrdinalIgnoreCase)
            || id.Equals(KevSourceId, StringComparison.OrdinalIgnoreCase));

    private static void ValidateSource(RuleSource source)
    {
        if (string.IsNullOrWhiteSpace(source.Name))
        {
            throw new InvalidOperationException("Give the source a name.");
        }
        if (source.Kind is RuleSourceKind.Builtin)
        {
            throw new InvalidOperationException("The built-in source can't be changed.");
        }
        if (source.Kind is RuleSourceKind.GitHubRepository && (source.Location?.Split('/').Length != GitHubLocationParts))
        {
            throw new InvalidOperationException("For a GitHub repository, give the location as owner/repository, for example VirtoCommerce/security-posture-rules.");
        }
    }

    private void ApplySource(RuleSourceEntity entity, RuleSource source, string actor)
    {
        entity.Name = source.Name.Trim();
        entity.Kind = source.Kind.ToString();
        var location = source.Location?.Trim();
        var token = source.Token?.Trim();
        // A SAS URL pasted as a feed's location: the query string is the credential, so it is kept with the token,
        // encrypted, and the location keeps only the address (locations are returned by the API and shown).
        if (source.Kind == RuleSourceKind.Feed && location is not null && VirtoFeeds.IsHttp(location) && location.Contains('?'))
        {
            var (url, query) = VirtoFeeds.SplitQuery(location);
            location = url;
            token = string.IsNullOrEmpty(token) ? query : token;
        }
        // Virto's feeds are trusted for what they are: the public feed's address and every system feed's trusted key come
        // from the server configuration only, so no one can point them at a feed of their own through the API
        if (!(entity.IsSystem && entity.Id == VirtoFeeds.PublicSourceId))
        {
            entity.Location = location;
        }
        entity.Path = source.Path?.Trim();
        if (!entity.IsSystem)
        {
            entity.Ref = string.IsNullOrWhiteSpace(source.Ref) ? null : source.Ref.Trim();
        }
        entity.Enabled = source.Enabled;
        entity.AutoActivate = source.AutoActivate;
        entity.Priority = source.Priority;
        if (token is not null)
        {
            entity.ProtectedToken = token.Length == 0 ? null : Protector.Protect(token);
        }
        entity.ModifiedBy = actor;
        entity.ModifiedDate = clock.UtcNow;
        entity.ConfiguredBy = actor;
    }

    public async Task DeleteSourceAsync(string id)
    {
        var entity = await db.RuleSources.FirstOrDefaultAsync(x => x.Id == id) ?? throw new InvalidOperationException("Source not found.");
        if (entity.IsSystem)
        {
            throw new InvalidOperationException("A system source can be turned off but not deleted.");
        }
        var versions = await db.RulePackVersions.Where(x => x.SourceId == id).ToListAsync();
        db.RulePackVersions.RemoveRange(versions);
        db.Advisories.RemoveRange(await db.Advisories.Where(x => x.SourceId == id).ToListAsync());
        db.RuleSources.Remove(entity);
        await db.SaveChangesAsync();
        controlRegistry.Invalidate();
    }

    public async Task EnsureBuiltinAsync()
    {
        var source = await db.RuleSources.FirstOrDefaultAsync(x => x.Id == BuiltinSourceId);
        if (source is null)
        {
            db.RuleSources.Add(new RuleSourceEntity
            {
                Id = BuiltinSourceId, Name = "Virto best practices (built in)", Kind = nameof(RuleSourceKind.Builtin), Enabled = true,
                IsSystem = true, Priority = BuiltinPriority, CreatedBy = SystemActor, CreatedDate = clock.UtcNow,
            });
            await db.SaveChangesAsync();
        }
        if (!await db.RuleSources.AnyAsync(x => x.Id == CustomSourceId))
        {
            db.RuleSources.Add(new RuleSourceEntity
            {
                Id = CustomSourceId, Name = "Custom rules", Kind = nameof(RuleSourceKind.LocalFolder), Location = null, Enabled = true,
                IsSystem = true, Priority = CustomPriority, CreatedBy = SystemActor, CreatedDate = clock.UtcNow,
            });
            await db.SaveChangesAsync();
        }
        await EnsureVirtoFeedsAsync();
        // Vulnerability data for VC-SC-001: without an advisory source the check passes on nothing. Added once, on the first
        // start of a new installation (no assessment yet), so a source an administrator deleted doesn't come back;
        // air-gapped installs disable them and use a local mirror instead.
        if (!await db.Assessments.AnyAsync()
            && !await db.RuleSources.AnyAsync(x => x.Kind == nameof(RuleSourceKind.Osv) || x.Kind == nameof(RuleSourceKind.GitHubAdvisories)))
        {
            db.RuleSources.Add(new RuleSourceEntity
            {
                Id = OsvSourceId, Name = "OSV.dev (NuGet advisories)", Kind = nameof(RuleSourceKind.Osv), Enabled = true,
                Priority = OsvPriority, CreatedBy = SystemActor, CreatedDate = clock.UtcNow,
            });
            if (!await db.RuleSources.AnyAsync(x => x.Kind == nameof(RuleSourceKind.Kev)))
            {
                db.RuleSources.Add(new RuleSourceEntity
                {
                    Id = KevSourceId, Name = "CISA Known Exploited Vulnerabilities", Kind = nameof(RuleSourceKind.Kev), Enabled = true,
                    Priority = KevPriority, CreatedBy = SystemActor, CreatedDate = clock.UtcNow,
                });
            }
            await db.SaveChangesAsync();
        }
        await CheckAsync(BuiltinSourceId);
    }

    /// <summary>
    /// Virto's two signed feeds, system sources on every installation (new and upgraded): they can be turned off, for
    /// example where a mirror is used instead, but not deleted, so they don't come back after a deletion. The public feed
    /// brings Virto's rule packs; the private one Virto's security advisories (which release of each line fixes a
    /// vulnerability), for customers with a SAS token: it stays off until a token is entered or configured.
    /// </summary>
    private async Task EnsureVirtoFeedsAsync()
    {
        var configuration = Configuration;
        var trustedKey = VirtoFeeds.TrustedKey(configuration);
        await EnsureVirtoFeedAsync(
            new VirtoFeedSpec(VirtoFeeds.PublicSourceId, VirtoFeeds.PublicSourceName, VirtoFeeds.PublicUrl(configuration), VirtoFeeds.DefaultPublicUrl,
                VirtoFeeds.RetiredPublicUrl, VirtoPublicPriority),
            trustedKey, enabled: true);
        var privateToken = VirtoFeeds.PrivateSasToken(configuration);
        // no default address: it comes from the customer's SAS URL, or from PrivateUrl
        var privateFeed = await EnsureVirtoFeedAsync(
            new VirtoFeedSpec(VirtoFeeds.PrivateSourceId, VirtoFeeds.PrivateSourceName, VirtoFeeds.PrivateUrl(configuration), DefaultUrl: null,
                VirtoFeeds.RetiredPrivateUrl, VirtoPrivatePriority),
            trustedKey, enabled: privateToken is not null);
        // a token added to the configuration later turns the feed on, unless a person has set the source up since
        if (privateToken is not null && !privateFeed.Enabled && privateFeed.ConfiguredBy is null)
        {
            privateFeed.Enabled = true;
        }
        await RetireLegacyAdvisoriesSourceAsync();
        await db.SaveChangesAsync();
    }

    /// <summary>
    /// Adds the feed; on an existing row only what the configuration sets is applied, so an edited location stays. A
    /// placeholder address of an unreleased build is replaced by the current default (none for the private feed).
    /// </summary>
    private async Task<RuleSourceEntity> EnsureVirtoFeedAsync(VirtoFeedSpec feed, string trustedKey, bool enabled)
    {
        var entity = await db.RuleSources.FirstOrDefaultAsync(x => x.Id == feed.Id);
        if (entity is null)
        {
            entity = new RuleSourceEntity
            {
                Id = feed.Id, Name = feed.Name, Kind = nameof(RuleSourceKind.Feed), Location = feed.ConfiguredUrl ?? feed.DefaultUrl, Ref = trustedKey,
                Enabled = enabled, IsSystem = true, Priority = feed.Priority, CreatedBy = SystemActor, CreatedDate = clock.UtcNow,
            };
            db.RuleSources.Add(entity);
        }
        else
        {
            // the public feed's address and the trusted key come from the configuration only (see ApplySource): a value
            // set through the API by an earlier build doesn't survive a restart
            var retired = string.Equals(entity.Location?.Trim(), feed.RetiredUrl, StringComparison.OrdinalIgnoreCase);
            var keepLocation = feed.Id != VirtoFeeds.PublicSourceId && !retired;
            entity.Location = feed.ConfiguredUrl ?? (keepLocation ? entity.Location : feed.DefaultUrl);
            entity.Ref = trustedKey;
        }
        await db.SaveChangesAsync();
        return entity;
    }

    /// <summary>
    /// The GitHub repository source of earlier builds: its pack versions move to the public feed (the same packs, so an
    /// active version stays active), its advisories go (the private feed brings them back), and the row is removed.
    /// </summary>
    private async Task RetireLegacyAdvisoriesSourceAsync()
    {
        // only the row an earlier build made (a system source): a person-made row with that id is not Virto's
        var legacy = await db.RuleSources.FirstOrDefaultAsync(x => x.Id == VirtoFeeds.LegacyAdvisoriesSourceId && x.IsSystem);
        if (legacy is null)
        {
            return;
        }
        var versions = await db.RulePackVersions.Where(x => x.SourceId == VirtoFeeds.LegacyAdvisoriesSourceId).ToListAsync();
        foreach (var version in versions)
        {
            var duplicate = await db.RulePackVersions.AnyAsync(x => x.SourceId == VirtoFeeds.PublicSourceId && x.PackId == version.PackId && x.Version == version.Version);
            if (duplicate)
            {
                db.RulePackVersions.Remove(version);
                continue;
            }
            version.SourceId = VirtoFeeds.PublicSourceId;
            version.SourceName = VirtoFeeds.PublicSourceName;
        }
        db.Advisories.RemoveRange(await db.Advisories.Where(x => x.SourceId == VirtoFeeds.LegacyAdvisoriesSourceId).ToListAsync());
        db.RuleSources.Remove(legacy);
        await db.SaveChangesAsync();
        controlRegistry.Invalidate();
    }

    public async Task CheckAllAsync(CancellationToken cancellationToken = default)
    {
        foreach (var id in await db.RuleSources.AsNoTracking().Where(x => x.Enabled && x.Id != CustomSourceId).Select(x => x.Id).ToListAsync(cancellationToken))
        {
            await CheckAsync(id, cancellationToken);
        }
    }

    public async Task<RuleSource> CheckAsync(string sourceId, CancellationToken cancellationToken = default)
    {
        var entity = await db.RuleSources.FirstOrDefaultAsync(x => x.Id == sourceId, cancellationToken) ?? throw new InvalidOperationException("Source not found.");
        var source = entity.ToModel();
        var token = SourceToken(entity);
        var messages = new List<string>();
        var missing = MissingPrivateFeedSetting(source, token);
        if (missing is not null)
        {
            entity.LastCheckSucceeded = false;
            entity.LastCheckedDate = clock.UtcNow;
            entity.LastStatus = missing;
            await db.SaveChangesAsync(cancellationToken);
            return ToModel(entity);
        }
        if (source.AutoActivate && !AutoActivationApplies(source))
        {
            messages.Add("Auto-activation applies to Virto's own feeds only; new versions from this source are staged for review.");
        }
        try
        {
            var reader = services.GetRequiredService<SourceReader>();
            var content = await reader.ReadAsync(source, token, cancellationToken);
            await ApplyContentAsync(source, content, messages, cancellationToken);
            entity.LastCheckSucceeded = true;
        }
        catch (Exception ex)
        {
            logger.LogWarning(ex, "Security Posture: source {Source} check failed", source.Name);
            messages.Add(ex.Message);
            entity.LastCheckSucceeded = false;
        }
        entity.LastCheckedDate = clock.UtcNow;
        var status = string.Join(" ", messages.Where(m => !string.IsNullOrEmpty(m)));
        entity.LastStatus = status.Length > MaxStatusLength ? status[..MaxStatusLength] : status;
        await db.SaveChangesAsync(cancellationToken);
        return ToModel(entity);
    }

    /// <summary>
    /// The source's token. For Virto's private feed the SAS from configuration (a secret store: environment variable,
    /// Key Vault) wins over a token entered in the source, so the hosting team rotates it in one place.
    /// </summary>
    private string SourceToken(RuleSourceEntity entity)
    {
        var token = string.IsNullOrEmpty(entity.ProtectedToken) ? null : Protector.Unprotect(entity.ProtectedToken);
        return entity.Id == VirtoFeeds.PrivateSourceId ? VirtoFeeds.PrivateSasToken(Configuration) ?? token : token;
    }

    /// <summary>
    /// Why Virto's private feed can't be read yet, or null. It isn't read without the customer's SAS token (the request
    /// would only be refused), nor without an address: it has no default, only the customer's SAS URL or PrivateUrl gives one.
    /// </summary>
    private static string MissingPrivateFeedSetting(RuleSource source, string token)
    {
        if (source.Id != VirtoFeeds.PrivateSourceId)
        {
            return null;
        }
        if (token is null)
        {
            return NeedsTokenStatus;
        }
        return string.IsNullOrEmpty(VirtoFeeds.Address(source.Location, token).BaseUrl) ? NeedsAddressStatus : null;
    }

    /// <summary>
    /// "16 advisories (60 affected versions)." A record is stored once per affected package and version range
    /// (a Virto advisory has one per release line), so the advisories are counted by their own id.
    /// </summary>
    public static string AdvisoriesStatus(IList<Advisory> advisories)
    {
        var records = advisories.Select(x => Advisory.DisplayId(x.Id)).Distinct(StringComparer.OrdinalIgnoreCase).Count();
        return records == advisories.Count
            ? $"{records} advisories."
            : $"{records} advisories ({advisories.Count} affected versions).";
    }

    private async Task ApplyContentAsync(RuleSource source, SourceContent content, List<string> messages, CancellationToken cancellationToken)
    {
        foreach (var pack in content.Packs)
        {
            messages.Add(await StageAsync(source, pack.Content, pack.Name, SystemActor, cancellationToken));
        }
        // Every source returns its whole list on each check, so what it no longer lists is withdrawn: a folder, a feed
        // or a repository that drops an advisory (or a mistaken one) stops reporting it at the next assessment.
        var isAdvisorySource = source.Kind is RuleSourceKind.Osv or RuleSourceKind.GitHubAdvisories;
        await UpsertAdvisoriesAsync(source.Id, content.Advisories);
        if (content.Advisories.Count > 0 || isAdvisorySource)
        {
            messages.Add(AdvisoriesStatus(content.Advisories));
        }
        if (content.ExploitedCves.Count > 0)
        {
            var marked = await MarkExploitedAsync(content.ExploitedCves);
            messages.Add($"{content.ExploitedCves.Count} exploited vulnerabilities known; {marked} advisories marked exploited.");
        }
        if (content.Packs.Count == 0 && content.Advisories.Count == 0 && content.ExploitedCves.Count == 0)
        {
            messages.Add("Nothing new.");
        }
    }

    /// <summary>Stages a pack version; <paramref name="createdBy"/> is recorded only on a version this call creates.</summary>
    private async Task<string> StageAsync(RuleSource source, string content, string name, string createdBy, CancellationToken cancellationToken)
    {
        ParsedRulePack pack;
        try
        {
            pack = RulePackParser.Parse(content);
        }
        catch (Exception ex)
        {
            return $"{name} rejected: {ex.Message}";
        }
        var known = await db.RulePackVersions.FirstOrDefaultAsync(x => x.PackId == pack.Id && x.Version == pack.Version && x.SourceId == source.Id, cancellationToken);
        if (known is not null)
        {
            return KnownVersionMessage(known, pack);
        }
        var active = await db.RulePackVersions.AsNoTracking().FirstOrDefaultAsync(x => x.PackId == pack.Id && x.State == nameof(RulePackState.Active), cancellationToken);
        var entity = new RulePackVersionEntity
        {
            Id = Guid.NewGuid().ToString("N"), SourceId = source.Id, SourceName = source.Name, PackId = pack.Id, Version = pack.Version,
            Title = pack.Title, Publisher = pack.Publisher, Sha256 = pack.Sha256, ControlCount = pack.Controls.Count, Content = content,
            CreatedBy = createdBy, CreatedDate = clock.UtcNow,
        };
        // the same pack another source already brought (Virto's repository publishes the pack the module ships): nothing to do
        if (IsSameAsActive(active, pack, content))
        {
            return $"{pack.Id} {pack.Version} is already active.";
        }
        if (active is not null && RulePackParser.CompareVersions(pack.Version, active.Version) <= 0)
        {
            return await RejectNotNewerAsync(entity, pack, active, cancellationToken);
        }
        return await StageNewerAsync(source, entity, pack, active, cancellationToken);
    }

    // line endings differ between a git checkout and GitHub's raw files
    private static bool IsSameAsActive(RulePackVersionEntity active, ParsedRulePack pack, string content) =>
        active is not null && (active.Sha256 == pack.Sha256 || active.Content?.ReplaceLineEndings("\n") == content?.ReplaceLineEndings("\n"));

    /// <summary>Stages a version newer than the active one (or the first one), then activates it when the source allows.</summary>
    private async Task<string> StageNewerAsync(RuleSource source, RulePackVersionEntity entity, ParsedRulePack pack, RulePackVersionEntity active, CancellationToken cancellationToken)
    {
        entity.State = nameof(RulePackState.Staged);
        var ignored = IgnoredVirtoControls(source, pack);
        entity.DiffJson = Json.Write(await ComputeDiffAsync(pack, active, ignored, cancellationToken));
        await SupersedeOlderStagedAsync(pack, cancellationToken);
        db.RulePackVersions.Add(entity);
        await db.SaveChangesAsync(cancellationToken);
        var ignoredNote = ignored.Count == 0 ? string.Empty : $" {ignored.Count} VC- control(s) in it are ignored: only Virto's own sources can define them.";
        if (AutoActivationApplies(source))
        {
            await ActivateCoreAsync(entity.Id, SystemActor, automatic: true);
            return $"{pack.Id} {pack.Version} activated.{ignoredNote}";
        }
        return $"{pack.Id} {pack.Version} staged for review.{ignoredNote}";
    }

    private static string KnownVersionMessage(RulePackVersionEntity known, ParsedRulePack pack)
    {
        if (known.Sha256 != pack.Sha256 && known.State != nameof(RulePackState.Rejected))
        {
            return $"{pack.Id} {pack.Version} changed without a new version number and was ignored; publish it as a new version.";
        }
        return string.Empty;
    }

    private async Task<string> RejectNotNewerAsync(RulePackVersionEntity entity, ParsedRulePack pack, RulePackVersionEntity active, CancellationToken cancellationToken)
    {
        entity.State = nameof(RulePackState.Rejected);
        entity.RejectReason = $"Version {pack.Version} is not newer than the active {active.Version}.";
        db.RulePackVersions.Add(entity);
        await db.SaveChangesAsync(cancellationToken);
        return $"{pack.Id} {pack.Version} rejected: not newer than {active.Version}.";
    }

    // An organization pack can't replace Virto's controls: its VC- controls are ignored when it runs (see ControlRegistry).
    private static List<string> IgnoredVirtoControls(RuleSource source, ParsedRulePack pack) =>
        ControlRegistry.MayDefineVirtoControls(source.Id, source.Kind.ToString(), source.Location, source.IsSystem, source.Ref)
            ? []
            : pack.Controls.Where(c => ControlRegistry.IsVirtoControl(c.Id)).Select(c => c.Id).ToList();

    // A reviewer only sees the newest waiting version of a pack: older staged versions of it are superseded.
    private async Task SupersedeOlderStagedAsync(ParsedRulePack pack, CancellationToken cancellationToken)
    {
        var older = await db.RulePackVersions.Where(x => x.PackId == pack.Id && x.State == nameof(RulePackState.Staged)).ToListAsync(cancellationToken);
        foreach (var previous in older.Where(x => RulePackParser.CompareVersions(x.Version, pack.Version) < 0))
        {
            previous.State = nameof(RulePackState.Superseded);
            previous.RejectReason = $"Replaced by {pack.Version} before anyone activated it.";
        }
    }

    /// <summary>
    /// Versions activate without review only from the built-in pack and from a feed Virto runs that asks for it
    /// (<see cref="ControlRegistry.IsTrustedVirtoFeed"/>). Every other source, a feed a person added included, stages new
    /// versions for a second person, whatever AutoActivate says: one person must not be able to change the rules alone.
    /// </summary>
    internal static bool AutoActivationApplies(RuleSource source) =>
        source.Kind == RuleSourceKind.Builtin
        || (source.AutoActivate && source.Id != CustomSourceId && ControlRegistry.IsTrustedVirtoFeed(source.Id, source.Kind.ToString(), source.IsSystem, source.Ref));

    /// <summary>The parts of a control that differ between two pack versions, in words a reviewer reads.</summary>
    internal static IList<string> ChangedParts(Control before, Control after)
    {
        var parts = new List<string>();
        void Compare(string name, object a, object b)
        {
            if (Json.Write(a) != Json.Write(b))
            {
                parts.Add(name);
            }
        }
        Compare("title", before.Title, after.Title);
        Compare("description", before.Description, after.Description);
        Compare("problem", before.Problem, after.Problem);
        Compare("severity", before.Severity, after.Severity);
        Compare("category", before.Category, after.Category);
        Compare("check", before.Check, after.Check);
        Compare("parameters", before.Parameters, after.Parameters);
        Compare("scope", before.AppliesTo, after.AppliesTo);
        Compare("fix", before.Remediation, after.Remediation);
        Compare("framework mapping", before.Frameworks, after.Frameworks);
        Compare("impact", before.Impact, after.Impact);
        Compare("worse together", before.WorseWith, after.WorseWith);
        return parts;
    }

    private async Task<PackDiff> ComputeDiffAsync(ParsedRulePack pack, RulePackVersionEntity active, IList<string> ignored, CancellationToken cancellationToken)
    {
        var diff = new PackDiff { PreviousVersion = active?.Version, Ignored = ignored.ToList() };
        // Ignored controls never run, in this version or the active one, so they are neither added, changed nor removed.
        var oldControls = active is null ? new List<Control>() : RulePackParser.Parse(active.Content).Controls.ToList();
        var oldMap = oldControls.Where(c => !ignored.Contains(c.Id, StringComparer.OrdinalIgnoreCase)).ToDictionary(c => c.Id, StringComparer.OrdinalIgnoreCase);
        var newMap = pack.Controls.Where(c => !ignored.Contains(c.Id, StringComparer.OrdinalIgnoreCase)).ToDictionary(c => c.Id, StringComparer.OrdinalIgnoreCase);
        diff.Added = newMap.Keys.Except(oldMap.Keys, StringComparer.OrdinalIgnoreCase).ToList();
        diff.Removed = oldMap.Keys.Except(newMap.Keys, StringComparer.OrdinalIgnoreCase).ToList();
        // Compare what the rule says, not the pack stamp every control carries (its pack version always differs).
        foreach (var id in newMap.Keys.Intersect(oldMap.Keys, StringComparer.OrdinalIgnoreCase))
        {
            var parts = ChangedParts(oldMap[id], newMap[id]);
            if (parts.Count == 0)
            {
                continue;
            }
            diff.Changed.Add(id);
            diff.ChangeNotes.Add($"{id}: {string.Join(", ", parts)}");
        }

        try
        {
            // Dry run of both versions on the current facts.
            var collector = services.GetRequiredService<IFactCollector>();
            var evaluator = services.GetRequiredService<IRuleEvaluator>();
            var emulator = services.GetRequiredService<IEmulatorService>();
            var profile = await services.GetRequiredService<IProfileService>().GetDefaultAsync();
            var facts = await collector.CollectAsync(await emulator.GetActiveScenarioIdAsync(), cancellationToken);
            var all = await controlRegistry.GetActiveControlsAsync();
            var current = all.ToList();
            // The registry keeps the built-in control wherever the pack's VC- control is ignored, so the dry run does the same.
            var proposed = all.Where(c => !string.Equals(c.PackId, pack.Id, StringComparison.OrdinalIgnoreCase) || ignored.Contains(c.Id, StringComparer.OrdinalIgnoreCase))
                .Concat(newMap.Values).ToList();
            var (scoreBefore, failingBefore) = DryRun(current, facts, evaluator, profile);
            var (scoreAfter, failingAfter) = DryRun(proposed, facts, evaluator, profile);
            diff.ScoreBefore = scoreBefore;
            diff.ScoreAfter = scoreAfter;
            diff.FindingsToOpen = failingAfter.Except(failingBefore).Count();
            diff.FindingsToClose = failingBefore.Except(failingAfter).Count();
        }
        catch (Exception ex)
        {
            logger.LogWarning(ex, "Security Posture: dry run of pack {Pack} failed", pack.Id);
        }
        return diff;
    }

    private static (int Score, HashSet<string> Failing) DryRun(IList<Control> controls, IDictionary<string, object> facts, IRuleEvaluator evaluator, Profile profile)
    {
        var assessment = new Assessment();
        foreach (var control in controls.Where(c => c.Check.Kind != "advisory"))
        {
            foreach (var r in evaluator.Evaluate(control, facts, profile.Overrides.FirstOrDefault(o => o.ControlId == control.Id)))
            {
                assessment.Results.Add(r);
            }
        }
        ScoreCalculator.Apply(assessment, controls, profile);
        return (assessment.Score, assessment.Results.Where(r => r.Outcome == CheckOutcome.Fail).Select(r => $"{r.ControlId}|{r.AssetKey}").ToHashSet());
    }

    public async Task<IList<RulePackVersion>> GetPackVersionsAsync(bool includeContent = false)
    {
        var items = await db.RulePackVersions.AsNoTracking().OrderBy(x => x.State == nameof(RulePackState.Staged) ? 0 : x.State == nameof(RulePackState.Active) ? 1 : 2)
            .ThenByDescending(x => x.CreatedDate).Take(MaxPackVersionsListed).ToListAsync();
        return items.Select(x => x.ToModel(includeContent)).ToList();
    }

    public async Task<RulePackVersion> GetPackVersionAsync(string id) =>
        (await db.RulePackVersions.AsNoTracking().FirstOrDefaultAsync(x => x.Id == id))?.ToModel(true);

    public Task<RulePackVersion> ActivateAsync(string versionId, string actor) => ActivateCoreAsync(versionId, actor, automatic: false);

    private async Task<RulePackVersion> ActivateCoreAsync(string versionId, string actor, bool automatic)
    {
        var version = await db.RulePackVersions.FirstOrDefaultAsync(x => x.Id == versionId) ?? throw new InvalidOperationException("Pack version not found.");
        if (version.State is not (nameof(RulePackState.Staged) or nameof(RulePackState.Superseded)))
        {
            throw new InvalidOperationException($"{version.PackId} {version.Version} is {version.State}; only a staged or superseded version can be activated.");
        }
        if (!automatic)
        {
            await EnsureSecondPersonAsync(version, actor);
        }
        foreach (var previous in await db.RulePackVersions.Where(x => x.PackId == version.PackId && x.State == nameof(RulePackState.Active)).ToListAsync())
        {
            previous.State = nameof(RulePackState.Superseded);
        }
        // Waiting versions that are not newer than the one activated can no longer be activated: stop offering them.
        var waiting = await db.RulePackVersions.Where(x => x.PackId == version.PackId && x.State == nameof(RulePackState.Staged) && x.Id != version.Id).ToListAsync();
        foreach (var stale in waiting.Where(x => RulePackParser.CompareVersions(x.Version, version.Version) <= 0))
        {
            stale.State = nameof(RulePackState.Superseded);
            stale.RejectReason = $"{version.Version} was activated instead.";
        }
        version.State = nameof(RulePackState.Active);
        version.ActivatedBy = actor;
        version.ActivatedDate = clock.UtcNow;
        await db.SaveChangesAsync();
        controlRegistry.Invalidate();
        var model = version.ToModel(false);
        await eventPublisher.Publish(new RulePackActivatedEvent(model));
        return model;
    }

    /// <summary>
    /// Four eyes: whoever configured a source (or wrote a custom rule) can't also activate what it brings in, so one account
    /// can't point the module at its own rules and switch them on alone. The built-in pack is exempt.
    /// </summary>
    private async Task EnsureSecondPersonAsync(RulePackVersionEntity version, string actor)
    {
        if (version.SourceId == CustomSourceId && string.Equals(version.CreatedBy, actor, StringComparison.OrdinalIgnoreCase))
        {
            throw new InvalidOperationException("You wrote this custom rule; another person must activate it.");
        }
        var source = version.SourceId is null ? null : await db.RuleSources.AsNoTracking().FirstOrDefaultAsync(x => x.Id == version.SourceId);
        if (source is not null && source.Kind != nameof(RuleSourceKind.Builtin)
            && string.Equals(source.ConfiguredBy ?? source.CreatedBy, actor, StringComparison.OrdinalIgnoreCase))
        {
            throw new InvalidOperationException("You configured this source; another person must activate its packs.");
        }
    }

    public async Task<RulePackVersion> DismissAsync(string versionId, string actor, string reason)
    {
        var version = await db.RulePackVersions.FirstOrDefaultAsync(x => x.Id == versionId) ?? throw new InvalidOperationException("Pack version not found.");
        if (version.State != nameof(RulePackState.Staged))
        {
            throw new InvalidOperationException("Only a staged version can be dismissed.");
        }
        version.State = nameof(RulePackState.Dismissed);
        version.RejectReason = reason;
        version.ModifiedBy = actor;
        version.ModifiedDate = clock.UtcNow;
        await db.SaveChangesAsync();
        return version.ToModel(false);
    }

    /// <summary>Custom rules live in one organization pack; each save stages a new version that another person activates.</summary>
    public async Task<RulePackVersion> SaveCustomRuleAsync(Control control, string actor)
    {
        ValidateCustomRule(control);
        var latest = await db.RulePackVersions.AsNoTracking().Where(x => x.PackId == CustomPackId)
            .OrderByDescending(x => x.CreatedDate).FirstOrDefaultAsync();
        var controls = latest is null ? new List<Control>() : RulePackParser.Parse(latest.Content).Controls.ToList();
        controls.RemoveAll(c => string.Equals(c.Id, control.Id, StringComparison.OrdinalIgnoreCase));
        control.Remediation ??= new ControlRemediation { Kind = "guided" };
        control.AppliesTo ??= new ControlScope();
        controls.Add(control);
        var version = latest is null ? "1.0.0" : BumpPatch(latest.Version);
        var content = CustomPackWriter.Write(CustomPackId, version, "Custom rules", actor, controls);
        // the pack must parse: otherwise staging only reports the error and there is no version to return
        _ = RulePackParser.Parse(content);
        var source = (await db.RuleSources.AsNoTracking().FirstAsync(x => x.Id == CustomSourceId)).ToModel();
        // the author is recorded only on the version created here, never on one that already existed
        var message = await StageAsync(source, content, CustomPackId, actor, CancellationToken.None);
        var staged = await db.RulePackVersions.AsNoTracking().FirstOrDefaultAsync(x => x.PackId == CustomPackId && x.Version == version)
            ?? throw new InvalidOperationException(string.IsNullOrEmpty(message) ? "The custom rule could not be staged." : message);
        return staged.ToModel(false);
    }

    private void ValidateCustomRule(Control control)
    {
        if (string.IsNullOrWhiteSpace(control.Id) || !control.Id.StartsWith("CUSTOM-", StringComparison.OrdinalIgnoreCase))
        {
            throw new InvalidOperationException("A custom rule id starts with CUSTOM-, for example CUSTOM-001.");
        }
        var evaluator = services.GetRequiredService<IRuleEvaluator>();
        var test = evaluator.Test(control.Check.Cel, new Dictionary<string, object>(), null);
        if (!test.Valid && test.Error?.Contains("compile", StringComparison.OrdinalIgnoreCase) == true)
        {
            throw new InvalidOperationException("The CEL expression doesn't compile: " + test.Error);
        }
    }

    private static string BumpPatch(string version)
    {
        var parts = version.Split('.');
        if (parts.Length == SemVerParts && int.TryParse(parts[PatchIndex], out var p))
        {
            return $"{parts[0]}.{parts[1]}.{p + 1}";
        }
        return version + ".1";
    }

    public async Task<IList<Advisory>> GetAdvisoriesAsync() =>
        (await db.Advisories.AsNoTracking().OrderByDescending(x => x.Severity).ThenBy(x => x.Id).Take(MaxAdvisoriesListed).ToListAsync()).Select(x => x.ToModel()).ToList();

    /// <summary>
    /// The row key of one affected range: an advisory can list several ranges for one package (OSV events, GitHub
    /// vulnerability entries), and each must survive. A key longer than the column keeps its head and hashes the rest.
    /// </summary>
    internal static string AdvisoryKey(Advisory advisory)
    {
        var key = $"{AdvisoryPrefix(advisory)}|{advisory.Introduced ?? "0"}|{advisory.Fixed}";
        if (key.Length <= MaxAdvisoryKeyLength)
        {
            return key;
        }
        var hash = Convert.ToHexStringLower(SHA256.HashData(Encoding.UTF8.GetBytes(key)))[..AdvisoryKeyHashLength];
        // head + "~" + hash fills the column exactly
        return key[..(MaxAdvisoryKeyLength - AdvisoryKeyHashLength - 1)] + "~" + hash;
    }

    private static string AdvisoryPrefix(Advisory advisory) => $"{advisory.Id}|{advisory.PackageName}";

    private static bool SameAdvisory(string rowId, string prefix) =>
        string.Equals(rowId, prefix, StringComparison.Ordinal) || rowId.StartsWith(prefix + "|", StringComparison.Ordinal);

    /// <summary>
    /// Replaces the source's advisories with the ones it lists now, in one save: an error part-way keeps the previous set
    /// (an empty set would let the vulnerable-library check pass on nothing). Rows are read in batches, not one by one.
    /// </summary>
    private async Task UpsertAdvisoriesAsync(string sourceId, IList<Advisory> advisories)
    {
        var previous = await db.Advisories.Where(x => x.SourceId == sourceId).ToListAsync();
        var exploitedIds = previous.Where(x => x.Exploited).Select(x => x.Id).ToList();
        var incoming = new Dictionary<string, Advisory>(StringComparer.Ordinal);
        foreach (var advisory in advisories)
        {
            incoming.TryAdd(AdvisoryKey(advisory), advisory);
        }

        // the rows with these keys: this source's, and another source's (the key doesn't name the source)
        var existing = previous.ToDictionary(x => x.Id, StringComparer.Ordinal);
        foreach (var batch in incoming.Keys.Where(id => !existing.ContainsKey(id)).Chunk(AdvisoryLookupBatch))
        {
            foreach (var row in await db.Advisories.Where(x => batch.Contains(x.Id)).ToListAsync())
            {
                existing[row.Id] = row;
            }
        }

        foreach (var (id, advisory) in incoming)
        {
            advisory.SourceId = sourceId;
            if (existing.TryGetValue(id, out var row))
            {
                row.Summary = advisory.Summary; row.Details = advisory.Details; row.Severity = (int)advisory.Severity; row.Fixed = advisory.Fixed;
                row.Introduced = advisory.Introduced; row.AliasesJson = Json.Write(advisory.Aliases); row.Url = advisory.Url;
                continue;
            }
            var entity = AdvisoryEntity.FromModel(advisory);
            entity.Id = id;
            // a new or re-keyed range keeps the advisory's exploited mark until the next KEV check
            var prefix = AdvisoryPrefix(advisory);
            entity.Exploited = exploitedIds.Exists(x => SameAdvisory(x, prefix));
            db.Advisories.Add(entity);
        }
        // what the source no longer lists, and rows keyed the old way ({Id}|{PackageName})
        db.Advisories.RemoveRange(previous.Where(x => !incoming.ContainsKey(x.Id)));
        await db.SaveChangesAsync();
    }

    private async Task<int> MarkExploitedAsync(ISet<string> cves)
    {
        var count = 0;
        foreach (var advisory in await db.Advisories.ToListAsync())
        {
            var aliases = Json.Read<List<string>>(advisory.AliasesJson);
            var exploited = aliases.Any(cves.Contains);
            if (exploited != advisory.Exploited)
            {
                advisory.Exploited = exploited;
            }
            if (exploited)
            {
                count++;
            }
        }
        await db.SaveChangesAsync();
        return count;
    }

    internal static string ReadEmbedded(string name)
    {
        var assembly = Assembly.GetExecutingAssembly();
        var resource = assembly.GetManifestResourceNames().First(n => n.EndsWith(name, StringComparison.OrdinalIgnoreCase));
        using var stream = assembly.GetManifestResourceStream(resource)!;
        using var reader = new StreamReader(stream);
        return reader.ReadToEnd();
    }
}

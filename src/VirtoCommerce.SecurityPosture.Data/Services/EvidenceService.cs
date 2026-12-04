using System;
using System.Collections.Generic;
using System.Linq;
using System.Security.Cryptography;
using System.Text;
using System.Text.Json;
using System.Threading.Tasks;
using Microsoft.EntityFrameworkCore;
using VirtoCommerce.Platform.Core.Common;
using VirtoCommerce.SecurityPosture.Core.Models;
using VirtoCommerce.SecurityPosture.Core.Services;
using VirtoCommerce.SecurityPosture.Data.Models;
using VirtoCommerce.SecurityPosture.Data.Repositories;

namespace VirtoCommerce.SecurityPosture.Data.Services;

/// <summary>Evidence packs for auditors: controls, results, decisions and approvals of a period, hash-chained.</summary>
public class EvidenceService(
    SecurityPostureDbContext db,
    IPostureSummaryService summaryService,
    IControlRegistry controlRegistry,
    IEmulatorService emulator,
    ISecurityPostureClock clock) : IEvidenceService
{
    /// <summary>How many of the latest packs the list shows.</summary>
    private const int MaxListedPacks = 100;

    private static readonly JsonSerializerOptions _indentedJson = new() { WriteIndented = true };

    public async Task<EvidencePack> CreateAsync(string framework, DateTime from, DateTime to, string actor)
    {
        if (to <= from)
        {
            throw new InvalidOperationException("The period end must be after its start.");
        }
        // coverage would come from the scenario while the findings are real: one pack must not mix them
        if (await emulator.GetActiveScenarioIdAsync() is { } scenario)
        {
            throw new InvalidOperationException($"The Lab scenario {scenario} is active. Stop it before creating evidence, so the pack shows real facts.");
        }
        var coverage = (await summaryService.GetCoverageAsync()).FirstOrDefault(c => string.Equals(c.Framework, framework, StringComparison.OrdinalIgnoreCase))
            ?? throw new InvalidOperationException($"No active control maps to {framework}.");
        var controls = (await controlRegistry.GetActiveControlsAsync())
            .Where(c => c.Frameworks.Any(f => string.Equals(f.Framework, framework, StringComparison.OrdinalIgnoreCase))).ToList();
        var controlIds = controls.Select(c => c.Id).ToList();

        var findings = await GetPeriodFindingsAsync(controlIds, from, to);
        var findingIds = findings.Select(f => f.Id).ToList();
        var exceptions = await db.RiskAcceptances.AsNoTracking().Where(x => findingIds.Contains(x.FindingId)).ToListAsync();
        var changes = await GetPeriodChangesAsync(findingIds, from, to);
        var assessments = await db.Assessments.AsNoTracking()
            .Where(x => x.ScenarioId == "" && x.CreatedDate >= from && x.CreatedDate <= to)
            .Where(x => x.State == nameof(AssessmentState.Completed) || x.State == nameof(AssessmentState.CompletedWithErrors))
            .OrderBy(x => x.CreatedDate).Select(x => new { x.Id, x.CreatedDate, x.Score, x.Passed, x.Failed, x.Trigger }).ToListAsync();
        var previous = await db.EvidencePacks.AsNoTracking().OrderByDescending(x => x.CreatedDate).Select(x => x.Sha256).FirstOrDefaultAsync();

        var content = new
        {
            schema = "virtocommerce.security-posture.evidence/v1",
            framework = coverage.Title,
            frameworkId = framework,
            mappingVerified = coverage.Verified,
            mappingNote = coverage.Verified ? null : "Control-to-requirement mapping is not verified by an assessor.",
            period = new { from, to },
            generatedBy = actor,
            requirements = coverage.Items.Select(i => new { i.Ref, i.Status, controls = i.ControlIds }),
            controls = controls.Select(c => new { c.Id, c.Title, c.Severity, c.PackId, c.PackVersion, references = c.Frameworks.Where(f => f.Framework == framework).Select(f => f.Ref) }),
            assessments = assessments,
            findings = findings.Select(f => new { f.Id, f.ControlId, f.Title, f.AssetName, f.State, severity = ((Severity)f.Severity).ToString(), f.FirstSeenDate, f.ResolvedDate, f.OwnerName, f.ExternalKey }),
            riskAcceptances = exceptions.Select(e => new { e.FindingId, e.Reason, e.CompensatingControl, e.ExpiresDate, e.State, e.RequestedBy, e.ApprovedBy }),
            changes = changes.Select(c => new { c.Number, c.ControlId, c.TargetName, c.BeforeValue, c.AfterValue, c.State, c.RequestedBy, c.RequestedVia, c.ApprovedBy, c.DecidedDate }),
            previousSha256 = previous,
        };
        var json = JsonSerializer.Serialize(content, Json.Options);
        var sha = Convert.ToHexStringLower(SHA256.HashData(Encoding.UTF8.GetBytes(json)));
        var existing = await db.EvidencePacks.AsNoTracking().FirstOrDefaultAsync(x => x.Sha256 == sha);
        if (existing is not null)
        {
            return existing.ToModel(false);
        }
        var entity = new EvidencePackEntity
        {
            Id = Guid.NewGuid().ToString("N"), Framework = framework, PeriodFrom = from, PeriodTo = to, Sha256 = sha, PreviousSha256 = previous,
            ControlCount = controls.Count, PassingControls = coverage.Passing, Findings = findings.Count, Exceptions = exceptions.Count,
            Content = json, CreatedBy = actor, CreatedDate = clock.UtcNow,
        };
        db.EvidencePacks.Add(entity);
        await db.SaveChangesAsync();
        return entity.ToModel(false);
    }

    /// <summary>Real (non-scenario) findings of the controls that were open at some point of the period.</summary>
    private Task<List<FindingEntity>> GetPeriodFindingsAsync(List<string> controlIds, DateTime from, DateTime to) =>
        db.Findings.AsNoTracking()
            .Where(x => x.ScenarioId == "" && controlIds.Contains(x.ControlId) && x.FirstSeenDate <= to)
            .Where(x => x.ResolvedDate == null || x.ResolvedDate >= from)
            .OrderBy(x => x.ControlId).ToListAsync();

    /// <summary>Changes of the findings that were decided within the period.</summary>
    private Task<List<ChangeRequestEntity>> GetPeriodChangesAsync(List<string> findingIds, DateTime from, DateTime to) =>
        db.ChangeRequests.AsNoTracking().Where(x => findingIds.Contains(x.FindingId) && x.DecidedDate >= from && x.DecidedDate <= to).ToListAsync();

    public async Task<IList<EvidencePack>> GetPacksAsync() =>
        (await db.EvidencePacks.AsNoTracking().OrderByDescending(x => x.CreatedDate).Take(MaxListedPacks).ToListAsync()).Select(x => x.ToModel(false)).ToList();

    public async Task<EvidencePack> GetAsync(string id) =>
        (await db.EvidencePacks.AsNoTracking().FirstOrDefaultAsync(x => x.Id == id))?.ToModel(true);

    public string Export(EvidencePack pack, string format)
    {
        using var doc = JsonDocument.Parse(pack.Content);
        var root = doc.RootElement;
        switch (format?.ToLowerInvariant())
        {
            case "oscal":
                {
                    var oscal = new Dictionary<string, object>
                    {
                        ["assessment-results"] = new Dictionary<string, object>
                        {
                            ["uuid"] = Guid.NewGuid().ToString(),
                            ["metadata"] = new Dictionary<string, object>
                            {
                                ["title"] = $"Security Posture evidence: {root.GetProperty("framework").GetString()}",
                                ["last-modified"] = pack.CreatedDate.ToString("O"),
                                ["version"] = pack.Sha256[..12],
                                ["oscal-version"] = "1.1.2",
                                ["remarks"] = root.TryGetProperty("mappingNote", out var note) && note.ValueKind == JsonValueKind.String ? note.GetString() : null,
                            },
                            ["results"] = new[]
                            {
                                new Dictionary<string, object>
                                {
                                    ["uuid"] = Guid.NewGuid().ToString(),
                                    ["title"] = "Security Posture assessments",
                                    ["start"] = pack.PeriodFrom.ToString("O"),
                                    ["end"] = pack.PeriodTo.ToString("O"),
                                    ["findings"] = root.GetProperty("requirements").EnumerateArray().Select(r => new Dictionary<string, object>
                                    {
                                        ["uuid"] = Guid.NewGuid().ToString(),
                                        ["title"] = r.GetProperty("ref").GetString(),
                                        ["target"] = new Dictionary<string, object>
                                        {
                                            ["type"] = "objective-id",
                                            ["target-id"] = r.GetProperty("ref").GetString(),
                                            ["status"] = new Dictionary<string, object> { ["state"] = r.GetProperty("status").GetString() == "Passing" ? "satisfied" : "not-satisfied" },
                                        },
                                        ["related-observations"] = r.GetProperty("controls").EnumerateArray().Select(c => new { observation_uuid = c.GetString() }),
                                    }).ToList(),
                                },
                            },
                        },
                    };
                    return JsonSerializer.Serialize(oscal, _indentedJson);
                }
            case "sarif":
                {
                    var results = root.GetProperty("findings").EnumerateArray()
                        .Where(f => f.GetProperty("state").GetString() is not ("Resolved" or "FalsePositive"))
                        .Select(f => new
                        {
                            ruleId = f.GetProperty("controlId").GetString(),
                            level = f.GetProperty("severity").GetString() is "Critical" or "High" ? "error" : "warning",
                            message = new { text = $"{f.GetProperty("title").GetString()} ({f.GetProperty("assetName").GetString()})" },
                        });
                    var sarif = new
                    {
                        version = "2.1.0",
                        runs = new[] { new { tool = new { driver = new { name = "Virto Commerce Security Posture", informationUri = "https://github.com/VirtoCommerce/vc-module-security-posture" } }, results } },
                    };
                    return JsonSerializer.Serialize(sarif, _indentedJson);
                }
            default:
                return JsonSerializer.Serialize(root, _indentedJson);
        }
    }
}

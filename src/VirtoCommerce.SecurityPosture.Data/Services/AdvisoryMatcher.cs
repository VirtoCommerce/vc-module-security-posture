using System;
using System.Collections.Generic;
using System.Linq;
using VirtoCommerce.Platform.Core.Common;
using VirtoCommerce.SecurityPosture.Core.Models;

namespace VirtoCommerce.SecurityPosture.Data.Services;

public static class AdvisoryMatcher
{
    /// <summary>An installed package as the facts describe it.</summary>
    private sealed record InstalledPackage(string PackageName, string Version, string Owner, string Source, List<IDictionary<string, object>> Others, string OthersText);

    /// <summary>The vulnerable copy of a package a failed result is about.</summary>
    private sealed record VulnerableCopy(string PackageName, string AssetName, string Version, string Owner, string Source, string OthersText);

    public static IList<CheckResult> Match(Control control, IDictionary<string, object> facts, IList<Advisory> advisories)
    {
        var results = new List<CheckResult>();
        if (!facts.TryGetValue("packages", out var p) || p is not IList<object> packages)
        {
            return results;
        }

        SetLineEnds(advisories);
        var all = packages.OfType<IDictionary<string, object>>().Select(ReadPackage).Where(x => x is not null).ToList();
        var installation = new Installation(facts, all);
        foreach (var installed in all)
        {
            var failure = MatchRunningVersion(control, installed, advisories, installation)
                ?? (IsLoaded(installed) ? null : MatchShippedCopies(control, installed, advisories, installation));
            if (failure is not null)
            {
                results.Add(failure);
            }
        }
        if (results.Count == 0)
        {
            results.Add(new CheckResult
            {
                ControlId = control.Id, AssetType = "package", AssetKey = "all-packages", AssetName = $"{packages.Count} installed packages",
                Outcome = CheckOutcome.Pass, Detail = $"No known vulnerability in {packages.Count} packages ({advisories.Count} advisories checked).",
            });
        }
        return results;
    }

    private static InstalledPackage ReadPackage(IDictionary<string, object> package)
    {
        var name = Text(package, "name");
        var version = Text(package, "version");
        if (name is null || version is null)
        {
            return null;
        }
        var others = package.TryGetValue("otherVersions", out var o) && o is IList<object> list ? list.OfType<IDictionary<string, object>>().ToList() : [];
        var othersText = others.Count == 0 ? null : string.Join(", ", others.Select(x => $"{x["version"]} ({x["module"]})"));
        return new InstalledPackage(name, version, Text(package, "module"), Text(package, "source"), others, othersText);
    }

    private static string Text(IDictionary<string, object> values, string key) =>
        values.TryGetValue(key, out var value) ? value?.ToString() : null;

    private static List<Advisory> Hits(IList<Advisory> advisories, string name, string version) =>
        advisories.Where(a => string.Equals(a.PackageName, name, StringComparison.OrdinalIgnoreCase) && IsIntroducedIn(a, version) && IsUnfixedIn(a, version)).ToList();

    private static bool IsIntroducedIn(Advisory advisory, string version) =>
        string.IsNullOrEmpty(advisory.Introduced) || advisory.Introduced == "0" || RulePackParser.CompareVersions(version, advisory.Introduced) >= 0;

    private static bool IsUnfixedIn(Advisory advisory, string version) =>
        string.IsNullOrEmpty(advisory.Fixed)
            ? string.IsNullOrEmpty(advisory.LineEnd) || RulePackParser.CompareVersions(version, advisory.LineEnd) < 0
            : RulePackParser.CompareVersions(version, advisory.Fixed) < 0;

    /// <summary>
    /// A Virto advisory's line without a fix is an open range in OSV; it ends where the same advisory's next line of the
    /// same package starts, so a newer line with its own fix isn't reported as unfixed.
    /// </summary>
    public static void SetLineEnds(IEnumerable<Advisory> advisories)
    {
        var comparer = Comparer<string>.Create(RulePackParser.CompareVersions);
        foreach (var group in advisories.Where(IsVirtoAdvisory).GroupBy(a => (Advisory.DisplayId(a.Id), a.PackageName?.ToLowerInvariant())))
        {
            var starts = group.Select(a => string.IsNullOrEmpty(a.Introduced) ? "0" : a.Introduced).Distinct().OrderBy(v => v, comparer).ToList();
            foreach (var open in group.Where(a => string.IsNullOrEmpty(a.Fixed)))
            {
                var from = string.IsNullOrEmpty(open.Introduced) ? "0" : open.Introduced;
                open.LineEnd = starts.FirstOrDefault(v => RulePackParser.CompareVersions(v, from) > 0);
            }
        }
    }

    /// <summary>Reports only vulnerable packages, so the result list stays readable.</summary>
    private static CheckResult MatchRunningVersion(Control control, InstalledPackage installed, IList<Advisory> advisories, Installation installation)
    {
        var hits = Hits(advisories, installed.PackageName, installed.Version);
        if (hits.Count == 0)
        {
            return null;
        }
        var copy = new VulnerableCopy(installed.PackageName, $"{installed.PackageName} {installed.Version}", installed.Version, installed.Owner, installed.Source, installed.OthersText);
        var plan = PlanFix(copy, hits, advisories, installation);
        return Fail(control, copy, hits, hits.Max(h => h.Severity),
            string.Join("; ", hits.Select(h => $"{Advisory.DisplayId(h.Id)}: {h.Summary} (fixed in {h.Fixed ?? "no fixed version"})")) + " " + plan.Sentence, plan);
    }

    /// <summary>
    /// The package runs in the process: the platform or a module brought a version that is loaded, so older copies other
    /// modules ship are never used and aren't reported. Only for a package that isn't loaded yet the shipped copies count.
    /// </summary>
    private static bool IsLoaded(InstalledPackage installed) =>
        string.Equals(installed.Source, "loaded", StringComparison.OrdinalIgnoreCase);

    /// <summary>A vulnerable copy that a module ships but nothing loads yet: low, it runs only if the load order changes.</summary>
    private static CheckResult MatchShippedCopies(Control control, InstalledPackage installed, IList<Advisory> advisories, Installation installation)
    {
        var name = installed.PackageName;
        var version = installed.Version;
        foreach (var shipped in installed.Others)
        {
            var shippedVersion = shipped["version"]?.ToString();
            var shippedHits = shippedVersion is null ? [] : Hits(advisories, name, shippedVersion);
            if (shippedHits.Count == 0)
            {
                continue;
            }
            var shippedBy = shipped["module"]?.ToString();
            var rest = installed.Others.Where(x => x != shipped).Select(x => $"{x["version"]} ({x["module"]})").ToList();
            var othersText = rest.Count == 0 ? $"{version} runs" : $"{version} runs; also {string.Join(", ", rest)}";
            var copy = new VulnerableCopy(name, $"{name} {shippedVersion} shipped by {shippedBy}", shippedVersion, shippedBy, "shipped", othersText);
            var plan = PlanFix(copy, shippedHits, advisories, installation);
            return Fail(control, copy, shippedHits, Severity.Low,
                $"{shippedBy} ships {name} {shippedVersion}, which has {string.Join(", ", shippedHits.Select(h => Advisory.DisplayId(h.Id)).Distinct())}; {version} is the version that runs now. Update the module, or remove its copy. " + plan.Sentence, plan);
        }
        return null;
    }

    private static CheckResult Fail(Control control, VulnerableCopy copy, List<Advisory> hits, Severity severity, string detail, FixPlan plan) => new()
    {
        ControlId = control.Id,
        AssetType = "package",
        AssetKey = copy.PackageName,
        AssetName = copy.AssetName,
        Outcome = CheckOutcome.Fail,
        Detail = detail,
        Evidence = new Dictionary<string, object>
        {
            ["package"] = copy.PackageName,
            ["installedVersion"] = copy.Version,
            ["fixedIn"] = hits.Select(h => h.Fixed).Where(f => f is not null).OrderByDescending(f => f, Comparer<string>.Create(RulePackParser.CompareVersions)).FirstOrDefault(),
            ["advisory.ids"] = string.Join(", ", hits.Select(h => h.Id)),
            ["advisory.severity"] = severity.ToString(),
            ["advisory.exploited"] = hits.Any(h => h.Exploited),
            // the module that brought this version, or platform / runtime
            ["module"] = copy.Owner,
            // loaded: runs in the process; deps or file: shipped, not loaded yet; shipped: an older copy next to the one that runs
            ["foundIn"] = copy.Source,
            ["otherShippedVersions"] = copy.OthersText,
            // what to update, who does it, and the version that fixes it on the installation's release line
            ["component"] = plan.Component,
            ["componentVersion"] = plan.ComponentVersion,
            ["owner"] = plan.Owner,
            ["fix.status"] = plan.Status,
            ["fix.version"] = plan.Version,
            ["fix.advisory"] = plan.Advisory,
            ["fix.openAdvisory"] = plan.OpenAdvisory,
            // what the Virto advisory says could happen and why, when one advisory governs the fix
            ["fix.summary"] = plan.Summary,
            ["fix.details"] = plan.Details,
        },
    };

    // ---------- Fix plan: the component to update, who updates it, and to which version ----------

    public const string ComponentPlatform = "platform";
    public const string ComponentRuntime = "runtime";
    public const string OwnerVirto = "virto";
    public const string OwnerPartner = "partner";
    public const string OwnerHosting = "hosting";
    /// <summary>A Virto advisory names the version of this component that fixes it on the installation's line.</summary>
    public const string FixAvailable = "available";
    /// <summary>A Virto component without a registered fix for the installation's line: ask Virto Commerce.</summary>
    public const string FixWaiting = "waiting";
    /// <summary>A module Virto doesn't publish: its author ships the fix.</summary>
    public const string FixAuthor = "author";
    /// <summary>The .NET runtime of the server: whoever hosts the platform updates it.</summary>
    public const string FixHosting = "hosting";

    private const string VirtoAdvisoryPrefix = "VCSA-";

    /// <summary>OpenAdvisory: an advisory of the same package that has no fixed release yet, so the update fixes the others only.</summary>
    public sealed record FixPlan(string Component, string ComponentVersion, string Owner, string Status, string Version, string Advisory, string Sentence, string OpenAdvisory = null)
    {
        /// <summary>The Virto advisory's summary and details, when exactly one advisory governs the fix.</summary>
        public string Summary { get; init; }

        public string Details { get; init; }
    }

    /// <summary>The platform's version, each module's version, and which component every package came with.</summary>
    private sealed class Installation
    {
        private readonly Dictionary<string, string> _componentVersions = new(StringComparer.OrdinalIgnoreCase);
        private readonly Dictionary<string, InstalledPackage> _packages = new(StringComparer.OrdinalIgnoreCase);

        public Installation(IDictionary<string, object> facts, IEnumerable<InstalledPackage> packages)
        {
            if (facts.TryGetValue("installation", out var i) && i is IDictionary<string, object> installation && installation.TryGetValue("platformVersion", out var pv))
            {
                _componentVersions[ComponentPlatform] = pv?.ToString();
            }
            if (facts.TryGetValue("modules", out var m) && m is IDictionary<string, object> modules)
            {
                foreach (var (id, version) in modules)
                {
                    _componentVersions[id] = version?.ToString();
                }
            }
            foreach (var package in packages)
            {
                _packages.TryAdd(package.PackageName, package);
            }
        }

        public string VersionOf(string component) => component is not null && _componentVersions.TryGetValue(component, out var v) ? v : null;

        public InstalledPackage Package(string name) => name is not null && _packages.TryGetValue(name, out var p) ? p : null;
    }

    public static bool IsVirtoAdvisory(Advisory advisory) => Advisory.DisplayId(advisory.Id)?.StartsWith(VirtoAdvisoryPrefix, StringComparison.OrdinalIgnoreCase) == true;

    /// <summary>Virto publishes the platform and the VirtoCommerce.* modules; any other module comes from its author (usually the SI).</summary>
    public static string OwnerOf(string component) => component switch
    {
        null or ComponentPlatform => OwnerVirto,
        ComponentRuntime => OwnerHosting,
        _ when component.StartsWith("VirtoCommerce.", StringComparison.OrdinalIgnoreCase) => OwnerVirto,
        _ => OwnerPartner,
    };

    /// <summary>
    /// What fixes a vulnerable package. The component is what brought it: the platform, a module or the .NET runtime.
    /// A Virto advisory (VCSA) gives the fixed version: either the package is the component's own (VCSA on
    /// VirtoCommerce.Platform.Core), or a VCSA lists the library's advisory (GHSA/CVE) among its aliases and says
    /// which release of the component ships the fixed library. Each VCSA range covers one release line, so the
    /// range that holds the installed version names the fix on the installation's own line (Stable 16 → 3.1076.x).
    /// </summary>
    private static FixPlan PlanFix(VulnerableCopy copy, List<Advisory> hits, IList<Advisory> advisories, Installation installation)
    {
        var component = string.IsNullOrEmpty(copy.Owner) ? ComponentPlatform : copy.Owner;
        var componentVersion = component == ComponentRuntime ? copy.Version : installation.VersionOf(component);
        var owner = OwnerOf(component);

        if (copy.Source == "shipped")
        {
            return PlanShippedCopyFix(component, componentVersion, owner);
        }

        // the component's own advisories: the package is Virto's. Several can hold the version: the newest fixed release
        // fixes all of them; one without a fix on this line keeps the plan waiting.
        var own = hits.Where(IsVirtoAdvisory).ToList();
        if (own.Count > 0)
        {
            return Choose(component, componentVersion, owner, own);
        }

        var linked = LinkedAdvisories(hits, advisories, installation, component);
        if (linked.Count > 0)
        {
            return Choose(component, componentVersion, owner, linked);
        }

        if (owner == OwnerHosting)
        {
            return PlanRuntimeFix(component, componentVersion, owner, hits);
        }
        return owner == OwnerVirto
            ? new FixPlan(component, componentVersion, owner, FixWaiting, null, null,
                $"No Virto Commerce release with the fix is registered for {Name(component)} {componentVersion} yet: contact Virto Commerce to learn when it's coming and how to reduce the risk meanwhile.")
            : new FixPlan(component, componentVersion, owner, FixAuthor, null, null,
                $"Ask the author of {component} (usually your SI) for a release with the fixed package.");
    }

    /// <summary>
    /// An old copy a module ships next to the version that runs: the fix is a release of that module with a newer
    /// copy, which no advisory names; the module's author (Virto for its modules) knows it.
    /// </summary>
    private static FixPlan PlanShippedCopyFix(string component, string componentVersion, string owner) =>
        owner == OwnerVirto
            ? new FixPlan(component, componentVersion, owner, FixWaiting, null, null,
                $"Update {component} when a release ships a fixed copy, or remove the copy; Virto Commerce can say which release does.")
            : new FixPlan(component, componentVersion, owner, FixAuthor, null, null,
                $"Ask the author of {component} for a release with a fixed copy, or remove the copy.");

    /// <summary>A library: the Virto advisories that name the library's advisory and hold this component's installed version.</summary>
    private static List<Advisory> LinkedAdvisories(List<Advisory> hits, IList<Advisory> advisories, Installation installation, string component)
    {
        var ids = hits.SelectMany(h => (h.Aliases ?? []).Append(Advisory.DisplayId(h.Id))).Where(x => x is not null).ToHashSet(StringComparer.OrdinalIgnoreCase);
        return advisories
            .Where(a => IsVirtoAdvisory(a) && a.Aliases?.Any(ids.Contains) == true)
            .Select(a => (Advisory: a, Package: installation.Package(a.PackageName)))
            .Where(x => x.Package is not null && string.Equals(x.Package.Owner ?? ComponentPlatform, component, StringComparison.OrdinalIgnoreCase))
            .Where(x => IsIntroducedIn(x.Advisory, x.Package.Version) && IsUnfixedIn(x.Advisory, x.Package.Version))
            .Select(x => x.Advisory)
            .ToList();
    }

    /// <summary>The .NET runtime: whoever hosts the platform updates it, to the newest fixed version when there is one.</summary>
    private static FixPlan PlanRuntimeFix(string component, string componentVersion, string owner, List<Advisory> hits)
    {
        var dotnet = hits.Select(h => h.Fixed).Where(f => f is not null).OrderByDescending(f => f, Comparer<string>.Create(RulePackParser.CompareVersions)).FirstOrDefault();
        return new FixPlan(component, componentVersion, owner, FixHosting, dotnet, null,
            dotnet is null ? "Whoever hosts the platform updates .NET on the server when a fixed version is out." : $"Update .NET on the server to {dotnet} or later; whoever hosts the platform does it.");
    }

    /// <summary>
    /// The newest fixed release among the advisories fixes all of them that have a fix; one without a fix on this line
    /// stays open (OpenAdvisory). Only when none has a fix is the plan waiting.
    /// </summary>
    private static FixPlan Choose(string component, string componentVersion, string owner, List<Advisory> advisories)
    {
        var unfixed = advisories.FirstOrDefault(h => h.Fixed is null);
        var newest = advisories.Where(h => h.Fixed is not null).OrderByDescending(h => h.Fixed, Comparer<string>.Create(RulePackParser.CompareVersions)).FirstOrDefault();
        // one advisory: its summary says what could happen; several: the title stays generic
        var single = advisories.Select(a => Advisory.DisplayId(a.Id)).Distinct(StringComparer.OrdinalIgnoreCase).Count() == 1 ? advisories[0] : null;
        if (newest is null)
        {
            // no advisory has a fix, so every one is unfixed: the first names the plan
            return Plan(component, componentVersion, owner, null, Advisory.DisplayId(advisories[0].Id)) with { Summary = single?.Summary, Details = single?.Details };
        }
        var plan = Plan(component, componentVersion, owner, newest.Fixed, Advisory.DisplayId(newest.Id)) with { Summary = single?.Summary, Details = single?.Details };
        if (unfixed is null)
        {
            return plan;
        }
        var open = Advisory.DisplayId(unfixed.Id);
        return plan with
        {
            OpenAdvisory = open,
            Sentence = plan.Sentence + (owner == OwnerVirto
                ? $" {open} has no fix yet: contact Virto Commerce to learn when it's coming and how to reduce the risk meanwhile."
                : $" {open} has no fixed release yet: ask the author of {component}."),
        };
    }

    private static FixPlan Plan(string component, string componentVersion, string owner, string fixedVersion, string advisory)
    {
        if (fixedVersion is not null)
        {
            return new FixPlan(component, componentVersion, owner, FixAvailable, fixedVersion, advisory,
                $"Update {Name(component)} to {fixedVersion} or later ({advisory}).");
        }
        if (owner == OwnerVirto)
        {
            return new FixPlan(component, componentVersion, owner, FixWaiting, null, advisory,
                $"{advisory} has no fix for {Name(component)} {componentVersion} yet: contact Virto Commerce to learn when it's coming and how to reduce the risk meanwhile.");
        }
        return new FixPlan(component, componentVersion, owner, FixAuthor, null, advisory,
            $"{advisory} has no fixed release yet: ask the author of {component}.");
    }

    private static string Name(string component) => component == ComponentPlatform ? "the platform" : component;
}

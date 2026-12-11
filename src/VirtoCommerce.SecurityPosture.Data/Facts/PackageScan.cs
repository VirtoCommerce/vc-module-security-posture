using System;
using System.Collections.Generic;
using System.IO;
using System.Linq;
using System.Reflection;
using System.Runtime.InteropServices;
using System.Text.Json;

namespace VirtoCommerce.SecurityPosture.Data.Facts;

/// <summary>Package name → the first version found. The loaded version is added first, so it wins.</summary>
public class PackageList
{
    private readonly Dictionary<string, Dictionary<string, object>> _items = new(StringComparer.OrdinalIgnoreCase);

    public int Count => _items.Count;

    public Dictionary<string, object> this[string name] => _items.GetValueOrDefault(name);

    public bool Add(string name, string version, string owner, string source)
    {
        if (string.IsNullOrWhiteSpace(name) || string.IsNullOrWhiteSpace(version))
        {
            return false;
        }
        if (_items.TryGetValue(name, out var existing))
        {
            Merge(existing, version, owner);
            return false;
        }
        _items[name] = new() { ["name"] = name, ["version"] = version, ["module"] = owner, ["source"] = source, ["otherVersions"] = new List<object>() };
        return true;
    }

    private static void Merge(Dictionary<string, object> existing, string version, string owner)
    {
        // a build stamp like 10.0.0-main-538cf2f in the assembly; the package that shipped it says 10.0.0
        var current = existing["version"]?.ToString();
        if (IsBuildStampOf(current, version))
        {
            existing["version"] = version;
            return;
        }
        // the same package shipped in another version: it runs if the load order changes, so it is checked too
        var others = (List<object>)existing["otherVersions"];
        if (!string.Equals(current, version, StringComparison.OrdinalIgnoreCase)
            && !others.Cast<Dictionary<string, object>>().Any(o => string.Equals(o["version"]?.ToString(), version, StringComparison.OrdinalIgnoreCase)))
        {
            others.Add(new Dictionary<string, object> { ["version"] = version, ["module"] = owner });
        }
    }

    private static bool IsBuildStampOf(string current, string version) =>
        current is not null && current.Contains('-') && !version.Contains('-') && current.Split('-')[0] == version;

    public List<object> ToFacts() => _items.Values.Cast<object>().ToList();
}

/// <summary>Finds the NuGet packages the platform runs with: loaded assemblies, the runtime packs and deps.json files.</summary>
public static class PackageScan
{
    // major.minor.build: the runtime pack version, and a NuGet version without its zero revision
    private const int VersionFieldCount = 3;
    private const int FourPartVersionLength = 4;
    private const int RevisionIndex = 3;

    public static string RuntimeDirectory => Path.GetFullPath(RuntimeEnvironment.GetRuntimeDirectory());

    /// <summary>
    /// Assemblies loaded in the process. The owner is the module whose bin folder ships that file (the platform loads
    /// modules from a probing copy, so the load path alone doesn't tell), else the module folder it was loaded from,
    /// else the platform. The shared framework is covered by <see cref="AddRuntime"/>.
    /// </summary>
    public static void AddLoaded(PackageList packages, IEnumerable<Assembly> assemblies, string runtimeDirectory, string platformDirectory, IList<(string Id, string Path)> modules)
    {
        var shippedBy = ShippedBy(modules);
        var sharedRoot = SharedFrameworkRoot(runtimeDirectory);
        foreach (var assembly in assemblies)
        {
            var location = Location(assembly);
            if (string.IsNullOrEmpty(location))
            {
                continue;
            }
            var full = Path.GetFullPath(location);
            if (sharedRoot is not null && full.StartsWith(sharedRoot, StringComparison.OrdinalIgnoreCase))
            {
                continue;
            }
            var name = assembly.GetName().Name;
            var owner = Owner(name, full, platformDirectory, shippedBy, modules);
            packages.Add(name, PackageVersion(assembly), owner, "loaded");
        }
    }

    private static Dictionary<string, string> ShippedBy(IList<(string Id, string Path)> modules)
    {
        var shippedBy = new Dictionary<string, string>(StringComparer.OrdinalIgnoreCase);
        foreach (var (id, path) in modules)
        {
            var bin = System.IO.Path.Combine(path, "bin");
            if (!Directory.Exists(bin))
            {
                continue;
            }
            foreach (var file in Directory.EnumerateFiles(bin, "*.dll"))
            {
                var fileName = System.IO.Path.GetFileNameWithoutExtension(file);
                // a module's own assemblies belong to it even when another module ships a copy
                if (fileName.StartsWith(id, StringComparison.OrdinalIgnoreCase) || !shippedBy.ContainsKey(fileName))
                {
                    shippedBy[fileName] = id;
                }
            }
        }
        return shippedBy;
    }

    private static string Owner(string name, string full, string platformDirectory, Dictionary<string, string> shippedBy, IList<(string Id, string Path)> modules)
    {
        // the platform's own copy wins: modules often ship the same libraries, but the platform's is the one loaded
        if (platformDirectory is not null && File.Exists(System.IO.Path.Combine(platformDirectory, name + ".dll")))
        {
            return "platform";
        }
        if (shippedBy.TryGetValue(name, out var shipper) && shipper is not null)
        {
            return shipper;
        }
        return modules.FirstOrDefault(m => full.StartsWith(WithSeparator(m.Path), StringComparison.OrdinalIgnoreCase)).Id ?? "platform";
    }

    /// <summary>The .NET and ASP.NET Core runtime packs: runtime advisories are published under these package names.</summary>
    public static void AddRuntime(PackageList packages, IEnumerable<Assembly> assemblies)
    {
        var rid = RuntimeInformation.RuntimeIdentifier;
        packages.Add($"Microsoft.NETCore.App.Runtime.{rid}", Environment.Version.ToString(VersionFieldCount), "runtime", "runtime");
        var aspNet = assemblies.FirstOrDefault(a => a.GetName().Name == "Microsoft.AspNetCore.Http.Abstractions");
        if (aspNet is not null)
        {
            packages.Add($"Microsoft.AspNetCore.App.Runtime.{rid}", PackageVersion(aspNet), "runtime", "runtime");
        }
    }

    /// <summary>Libraries a deps.json lists; project references get <paramref name="projectVersion"/> (skipped when null).</summary>
    public static void AddDeps(PackageList packages, string depsFile, string owner, string projectVersion)
    {
        try
        {
            using var doc = JsonDocument.Parse(File.ReadAllText(depsFile));
            if (!doc.RootElement.TryGetProperty("libraries", out var libraries))
            {
                return;
            }
            foreach (var lib in libraries.EnumerateObject())
            {
                var type = lib.Value.TryGetProperty("type", out var t) ? t.GetString() : null;
                var parts = lib.Name.Split('/');
                if (parts.Length != 2)
                {
                    continue;
                }
                if (type == "package")
                {
                    packages.Add(parts[0], parts[1], owner, "deps");
                }
                else if (type == "project" && projectVersion is not null)
                {
                    packages.Add(parts[0], projectVersion, owner, "deps");
                }
            }
        }
        catch (Exception ex) when (ex is IOException or JsonException or UnauthorizedAccessException)
        {
            // unreadable deps.json: skip it
        }
    }

    /// <summary>
    /// DLL files in a folder that nothing listed yet (not loaded, not in a deps.json): the version comes from the
    /// file's version resource, so the assembly isn't loaded.
    /// </summary>
    public static void AddFiles(PackageList packages, string folder, string owner)
    {
        if (!Directory.Exists(folder))
        {
            return;
        }
        foreach (var file in Directory.EnumerateFiles(folder, "*.dll"))
        {
            var name = System.IO.Path.GetFileNameWithoutExtension(file);
            if (packages[name] is not null)
            {
                continue;
            }
            try
            {
                var info = System.Diagnostics.FileVersionInfo.GetVersionInfo(file);
                var version = new[] { info.ProductVersion?.Split('+')[0].Trim(), info.FileVersion }.Select(Normalize).FirstOrDefault(v => v is not null);
                packages.Add(name, version, owner, "file");
            }
            catch (Exception ex) when (ex is IOException or UnauthorizedAccessException)
            {
                // unreadable file: skip it
            }
        }
    }

    /// <summary>
    /// The NuGet version of an assembly: the informational version without the commit hash (what package builds set),
    /// then the file version, then the assembly version. Null when none of them looks like a version.
    /// </summary>
    public static string PackageVersion(Assembly assembly)
    {
        var informational = assembly.GetCustomAttribute<AssemblyInformationalVersionAttribute>()?.InformationalVersion;
        string[] candidates =
        [
            informational?.Split('+')[0].Trim(),
            assembly.GetCustomAttribute<AssemblyFileVersionAttribute>()?.Version,
            assembly.GetName().Version?.ToString(),
        ];
        return candidates.Select(Normalize).FirstOrDefault(v => v is not null);
    }

    /// <summary>1.2.3.0 → 1.2.3 (NuGet drops a zero revision); "", "0.0.0.0" and non-numeric values → null.</summary>
    public static string Normalize(string version)
    {
        if (string.IsNullOrWhiteSpace(version) || !char.IsDigit(version[0]) || version == "0.0.0.0")
        {
            return null;
        }
        var parts = version.Split('-', 2);
        var numbers = parts[0].Split('.');
        if (numbers.Length == FourPartVersionLength && numbers[RevisionIndex] == "0")
        {
            parts[0] = string.Join('.', numbers.Take(VersionFieldCount));
        }
        return parts.Length == 2 ? $"{parts[0]}-{parts[1]}" : parts[0];
    }

    private static string Location(Assembly assembly)
    {
        try
        {
            return assembly.IsDynamic ? null : assembly.Location;
        }
        catch (NotSupportedException)
        {
            return null;
        }
    }

    private static string WithSeparator(string path) => path.TrimEnd(Path.DirectorySeparatorChar, Path.AltDirectorySeparatorChar) + Path.DirectorySeparatorChar;

    // …/dotnet/shared/Microsoft.NETCore.App/10.0.x/ → …/dotnet/shared/, which covers Microsoft.AspNetCore.App too
    private static string SharedFrameworkRoot(string runtimeDirectory)
    {
        if (string.IsNullOrEmpty(runtimeDirectory))
        {
            return null;
        }
        var dir = new DirectoryInfo(Path.GetFullPath(runtimeDirectory).TrimEnd(Path.DirectorySeparatorChar, Path.AltDirectorySeparatorChar));
        var shared = dir.Parent?.Parent;
        return WithSeparator(shared is not null && shared.Name.Equals("shared", StringComparison.OrdinalIgnoreCase) ? shared.FullName : dir.FullName);
    }
}

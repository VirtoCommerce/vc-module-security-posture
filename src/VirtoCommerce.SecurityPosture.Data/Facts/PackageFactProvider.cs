using System;
using System.IO;
using System.Linq;
using System.Threading;
using System.Threading.Tasks;
using VirtoCommerce.Platform.Core.Modularity;
using VirtoCommerce.SecurityPosture.Core.Services;

namespace VirtoCommerce.SecurityPosture.Data.Facts;

/// <summary>
/// Every library the platform runs with, as NuGet package name and version: the assemblies loaded in this process,
/// the .NET and ASP.NET runtime, then what the platform's and the modules' deps.json files list.
/// </summary>
public class PackageFactProvider(IModuleService moduleService) : IFactProvider
{
    public string Area => "packages";

    public Task<object> CollectAsync(CancellationToken cancellationToken)
    {
        var installed = moduleService.GetInstalledModules().ToList();
        var folders = installed.Where(m => !string.IsNullOrEmpty(m.FullPhysicalPath)).Select(m => (m.Id, Path: Path.GetFullPath(m.FullPhysicalPath))).ToList();
        var assemblies = AppDomain.CurrentDomain.GetAssemblies();
        var packages = new PackageList();

        // what actually runs comes first, so its version wins over what deps.json files list
        PackageScan.AddLoaded(packages, assemblies, PackageScan.RuntimeDirectory, AppContext.BaseDirectory, folders);
        PackageScan.AddRuntime(packages, assemblies);
        foreach (var depsFile in Directory.EnumerateFiles(AppContext.BaseDirectory, "*.deps.json"))
        {
            PackageScan.AddDeps(packages, depsFile, "platform", null);
        }
        foreach (var module in installed)
        {
            var version = module.Version.ToString();
            // the module's own assemblies are published as NuGet packages with the module's version
            foreach (var suffix in new[] { "Core", "Data" })
            {
                packages.Add($"{module.Id}.{suffix}", version, module.Id, "module");
            }
            var bin = string.IsNullOrEmpty(module.FullPhysicalPath) ? null : Path.Combine(module.FullPhysicalPath, "bin");
            if (bin is null || !Directory.Exists(bin))
            {
                continue;
            }
            foreach (var depsFile in Directory.EnumerateFiles(bin, "*.deps.json"))
            {
                PackageScan.AddDeps(packages, depsFile, module.Id, version);
            }
            // a module packaged without deps.json still ships its libraries
            PackageScan.AddFiles(packages, bin, module.Id);
        }
        return Task.FromResult<object>(packages.ToFacts());
    }
}

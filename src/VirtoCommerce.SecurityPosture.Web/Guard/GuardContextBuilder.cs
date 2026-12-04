using System;
using System.Collections;
using System.Collections.Generic;
using System.Linq;
using System.Threading.Tasks;
using OpenIddict.Abstractions;
using VirtoCommerce.Platform.Core.Security;
using VirtoCommerce.Platform.Core.Settings;
using VirtoCommerce.SecurityPosture.Core.Models;
using VirtoCommerce.SecurityPosture.Data.Guard.Enforcement;

namespace VirtoCommerce.SecurityPosture.Web.Guard;

/// <summary>Who calls a guarded endpoint.</summary>
public record GuardCaller(string Actor, string Client, string IpAddress, bool IsBreakGlass);

/// <summary>The contexts to evaluate for one request, or a refusal that needs no evaluation.</summary>
public class GuardBuildResult
{
    public IList<GuardContext> Contexts { get; set; } = [];

    /// <summary>Set when the request is refused outright (the guard's own settings through the settings API).</summary>
    public string Refusal { get; set; }
}

/// <summary>
/// Builds the guard contexts of a platform request from its action arguments (the new state) and the platform's current
/// state (the old one), loaded before the action runs. Arguments are found by type, so a renamed parameter doesn't
/// switch the guard off.
/// </summary>
public partial class GuardContextBuilder(IGuardStateLoader loader)
{
    public const string GuardSettingsRefusal = "The guard level changes only through Security › Guard";
    public const string ReplaceAllRefusal = "Saving all settings with replaceAll would reset the Guard settings; they change only through Security › Guard";
    private const string ReplaceAllArgument = "replaceAll";

    public async Task<GuardBuildResult> BuildAsync(GuardEndpoint endpoint, IDictionary<string, object> arguments, GuardCaller caller)
    {
        arguments ??= new Dictionary<string, object>();
        var result = await Handlers[endpoint.Kind](this, arguments, caller, endpoint.Kind);

        foreach (var context in result.Contexts)
        {
            context.Operation = endpoint.Operation;
            context.Actor = caller.Actor;
            context.Client = caller.Client;
            context.IpAddress = caller.IpAddress;
        }
        return result;
    }

    private delegate Task<GuardBuildResult> Handler(GuardContextBuilder builder, IDictionary<string, object> arguments, GuardCaller caller, GuardEndpointKind kind);

    private static readonly Dictionary<GuardEndpointKind, Handler> Handlers = new()
    {
        [GuardEndpointKind.UserCreate] = async (b, a, _, k) => Single(await b.UserSaveAsync(Arg<ApplicationUser>(a), k)),
        [GuardEndpointKind.UserUpdate] = async (b, a, _, k) => Single(await b.UserSaveAsync(Arg<ApplicationUser>(a), k)),
        [GuardEndpointKind.UserDelete] = async (b, a, _, _) => Many(await b.UserDeleteAsync(Arg<string[]>(a))),
        [GuardEndpointKind.UserLock] = async (b, a, _, _) => Single(await b.UserLockAsync(StringArg(a, "id"), locked: true)),
        [GuardEndpointKind.UserUnlock] = async (b, a, _, _) => Single(await b.UserLockAsync(StringArg(a, "id"), locked: false)),
        [GuardEndpointKind.UserResetPassword] = async (b, a, c, _) => Single(await b.PasswordAsync(StringArg(a, "userName"), c.Actor)),
        [GuardEndpointKind.UserChangePassword] = async (b, a, c, _) => Single(await b.PasswordAsync(StringArg(a, "userName"), c.Actor)),
        [GuardEndpointKind.RoleUpdate] = async (b, a, _, _) => Single(await b.RoleSaveAsync(Arg<Role>(a))),
        [GuardEndpointKind.RoleDelete] = async (b, a, _, _) => Many(await b.RoleDeleteAsync(Arg<string[]>(a))),
        [GuardEndpointKind.ApiKeySave] = async (b, a, _, _) => Single(await b.ApiKeySaveAsync(Arg<UserApiKey>(a))),
        [GuardEndpointKind.ApiKeyRegenerate] = async (b, a, _, _) => Single(await b.ApiKeyRegenerateAsync(StringArg(a, "keyId"))),
        [GuardEndpointKind.OAuthAppSave] = async (b, a, _, _) => Single(await b.OAuthAppSaveAsync(Arg<OpenIddictApplicationDescriptor>(a))),
        [GuardEndpointKind.ModuleInstall] = (_, a, _, k) => Task.FromResult(Single(ModuleChange(a, k))),
        [GuardEndpointKind.ModuleUpdate] = (_, a, _, k) => Task.FromResult(Single(ModuleChange(a, k))),
        [GuardEndpointKind.ModuleUninstall] = (_, a, _, k) => Task.FromResult(Single(ModuleChange(a, k))),
        [GuardEndpointKind.SettingsSave] = (b, a, c, _) => b.SettingsAsync(SettingPairs(a), c),
        [GuardEndpointKind.SettingsV2Save] = (b, a, c, _) => ReplacesAll(a) && !c.IsBreakGlass
            ? Task.FromResult(new GuardBuildResult { Refusal = ReplaceAllRefusal })
            : b.SettingsAsync(SettingPairs(a), c),
    };

    /// <summary>settings v2 with replaceAll=true resets every setting it doesn't name, the guard's own included.</summary>
    internal static bool ReplacesAll(IDictionary<string, object> arguments) =>
        arguments.TryGetValue(ReplaceAllArgument, out var value) && value is true;

    private static GuardBuildResult Single(GuardContext context) => new() { Contexts = context is null ? [] : [context] };

    private static GuardBuildResult Many(IList<GuardContext> contexts) => new() { Contexts = contexts };

    internal static T Arg<T>(IDictionary<string, object> arguments) where T : class =>
        arguments.Values.OfType<T>().FirstOrDefault();

    internal static string StringArg(IDictionary<string, object> arguments, string name) =>
        arguments.TryGetValue(name, out var value) ? value as string : arguments.Values.OfType<string>().FirstOrDefault();

    private static GuardContext NewContext(string target, IDictionary<string, object> oldMap, IDictionary<string, object> newMap, string summary) => new()
    {
        TargetKey = target,
        TargetName = target,
        Old = oldMap,
        New = newMap,
        Summary = summary,
    };

    private static List<object> List(IEnumerable<string> values) => (values ?? []).Select(v => (object)v).ToList();

    // ---- modules ----

    private const string ModulesKey = "modules";
    private const string ActionKey = "action";

    private static GuardContext ModuleChange(IDictionary<string, object> arguments, GuardEndpointKind kind)
    {
        var ids = ModuleIds(arguments);
        if (ids.Count == 0)
        {
            return null;
        }
        var action = kind switch
        {
            GuardEndpointKind.ModuleInstall => "install",
            GuardEndpointKind.ModuleUpdate => "update",
            _ => "uninstall",
        };
        var target = string.Join(", ", ids);
        var oldMap = new Dictionary<string, object> { [ModulesKey] = new List<object>(), [ActionKey] = string.Empty };
        var newMap = new Dictionary<string, object> { [ModulesKey] = List(ids), [ActionKey] = action };
        return NewContext(target, oldMap, newMap, $"{char.ToUpperInvariant(action[0])}{action[1..]} {target}");
    }

    /// <summary>Module ids from ModuleDescriptor[] / ModuleInstallRequest[] bodies (both have Id) or a moduleId route value.</summary>
    internal static IList<string> ModuleIds(IDictionary<string, object> arguments)
    {
        if (arguments.TryGetValue("moduleId", out var single) && single is string id && !string.IsNullOrEmpty(id))
        {
            return [id];
        }
        var items = arguments.Values.OfType<IEnumerable>().Where(x => x is not string).SelectMany(x => x.Cast<object>());
        return items
            .Select(x => x?.GetType().GetProperty("Id")?.GetValue(x) as string)
            .Where(x => !string.IsNullOrEmpty(x))
            .Distinct(StringComparer.OrdinalIgnoreCase)
            .ToList();
    }

    // ---- settings ----

    private const string NamesKey = "names";
    private const string SecurityNamesKey = "securityNames";
    private const string GuardNamesKey = "guardNames";
    private const string FirstBreakGlassKey = "firstBreakGlass";

    /// <summary>Name/value pairs from an ObjectSettingEntry[] body (settings API) or a { name: value } body (settings v2).</summary>
    internal static IList<KeyValuePair<string, object>> SettingPairs(IDictionary<string, object> arguments)
    {
        var entries = Arg<ObjectSettingEntry[]>(arguments) ?? Arg<IEnumerable<ObjectSettingEntry>>(arguments)?.ToArray();
        if (entries is not null)
        {
            return entries.Where(e => e is not null && !string.IsNullOrEmpty(e.Name))
                .Select(e => new KeyValuePair<string, object>(e.Name, e.Value)).ToList();
        }
        var values = Arg<IDictionary<string, object>>(arguments);
        return values?.ToList() ?? [];
    }

    // naming the first break-glass account (nothing else of the guard changes) is allowed and recorded: before it there is
    // nobody who could approve guard changes in an emergency
    private static bool IsFirstBreakGlass(IList<string> guardNames, IDictionary<string, object> current) =>
        guardNames.Count == 1
        && string.Equals(guardNames[0], GuardPrivileges.GuardBreakGlassSetting, StringComparison.OrdinalIgnoreCase)
        && GuardPrivileges.SplitList(current.TryGetValue(GuardPrivileges.GuardBreakGlassSetting, out var stored) ? stored?.ToString() : null).Count == 0;

    private async Task<GuardBuildResult> SettingsAsync(IList<KeyValuePair<string, object>> pairs, GuardCaller caller)
    {
        if (pairs.Count == 0)
        {
            return new GuardBuildResult();
        }
        var current = await loader.GetSettingValuesAsync(pairs.Select(p => p.Key).ToList());
        var changed = pairs
            .Where(p => !GuardValueComparer.SameValue(p.Value, current.TryGetValue(p.Key, out var stored) ? stored : null))
            .Select(p => p.Key)
            .Distinct(StringComparer.OrdinalIgnoreCase)
            .ToList();

        if (changed.Exists(GuardPrivileges.IsGuardStateSetting) && !caller.IsBreakGlass)
        {
            return new GuardBuildResult { Refusal = GuardSettingsRefusal };
        }

        var guardNames = changed.Where(GuardPrivileges.IsGuardSetting).ToList();
        var securityNames = changed.Where(n => GuardPrivileges.IsSecuritySetting(n) && !GuardPrivileges.IsGuardSetting(n)).ToList();
        if (securityNames.Count == 0 && guardNames.Count == 0)
        {
            return new GuardBuildResult();
        }
        var oldMap = new Dictionary<string, object>
        {
            [NamesKey] = new List<object>(), [SecurityNamesKey] = new List<object>(), [GuardNamesKey] = new List<object>(), [FirstBreakGlassKey] = false,
        };
        var newMap = new Dictionary<string, object>
        {
            [NamesKey] = List(changed), [SecurityNamesKey] = List(securityNames), [GuardNamesKey] = List(guardNames),
            [FirstBreakGlassKey] = IsFirstBreakGlass(guardNames, current),
        };
        var target = string.Join(", ", guardNames.Concat(securityNames));
        return Single(NewContext(target, oldMap, newMap, $"Change security settings: {target}"));
    }
}

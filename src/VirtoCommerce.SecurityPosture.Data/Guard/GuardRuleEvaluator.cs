using System;
using System.Collections.Concurrent;
using System.Collections.Generic;
using Celly;
using Celly.Checking;
using Celly.Types;
using Microsoft.Extensions.Logging;
using VirtoCommerce.SecurityPosture.Core.Models;
using VirtoCommerce.SecurityPosture.Data.Services;

namespace VirtoCommerce.SecurityPosture.Data.Guard;

/// <summary>
/// Runs the `when` expressions of guard rules. Guard rules see the operation context (op, actor, client, target, old, new),
/// not the fact areas of controls, so they have their own CEL environment; compiled programs are cached by expression text.
/// </summary>
public class GuardRuleEvaluator(ILogger<GuardRuleEvaluator> logger)
{
    // Guard rules come from a few packs; the cap keeps arbitrary expressions from growing the cache without bound.
    private const int MaxCachedPrograms = 500;

    private readonly CelEnv _env = CelEnv.Create(new CelEnvSettings
    {
        Declarations =
        [
            new VariableDecl("op", CelType.Dyn),
            new VariableDecl("actor", CelType.Dyn),
            new VariableDecl("client", CelType.Dyn),
            new VariableDecl("target", CelType.Dyn),
            new VariableDecl("old", CelType.Dyn),
            new VariableDecl("new", CelType.Dyn),
        ],
    });

    private readonly ConcurrentDictionary<string, CelProgram> _programs = new();

    /// <summary>The variables a guard rule sees; <c>old</c> and <c>new</c> become plain maps and lists.</summary>
    public static Dictionary<string, object> ToVariables(GuardContext context) => new()
    {
        ["op"] = context.Operation ?? string.Empty,
        ["actor"] = context.Actor ?? string.Empty,
        ["client"] = context.Client ?? string.Empty,
        ["target"] = context.TargetKey ?? string.Empty,
        ["old"] = FactJson.Normalize(context.Old ?? new Dictionary<string, object>()),
        ["new"] = FactJson.Normalize(context.New ?? new Dictionary<string, object>()),
    };

    /// <summary>True when the rule applies. A rule that doesn't compile or fails on the context doesn't apply (and is logged).</summary>
    public bool Matches(GuardRule rule, Dictionary<string, object> variables)
    {
        var (value, error) = Evaluate(rule.When, variables);
        if (error is not null)
        {
            logger.LogWarning("Security Guard: rule {RuleId} can't be evaluated: {Error}", rule.Id, error);
            return false;
        }
        return value is "true" or "True";
    }

    /// <summary>Compiles and runs one expression; returns the value as text, or the error.</summary>
    public (string Value, string Error) Evaluate(string cel, Dictionary<string, object> variables)
    {
        try
        {
            var value = GetProgram(cel).Eval(variables);
            return (value?.ToString(), null);
        }
        catch (Exception ex)
        {
            return (null, ex.Message);
        }
    }

    private CelProgram GetProgram(string cel)
    {
        if (_programs.TryGetValue(cel, out var cached))
        {
            return cached;
        }
        var program = _env.Compile(cel);
        if (_programs.Count < MaxCachedPrograms)
        {
            _programs.TryAdd(cel, program);
        }
        return program;
    }
}

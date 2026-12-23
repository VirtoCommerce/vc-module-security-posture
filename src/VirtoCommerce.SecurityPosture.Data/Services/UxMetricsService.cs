using System;
using System.Collections.Generic;
using System.Linq;
using System.Threading.Tasks;
using Microsoft.EntityFrameworkCore;
using VirtoCommerce.Platform.Core.Common;
using VirtoCommerce.SecurityPosture.Core.Models;
using VirtoCommerce.SecurityPosture.Core.Services;
using VirtoCommerce.SecurityPosture.Data.Models;
using VirtoCommerce.SecurityPosture.Data.Repositories;

namespace VirtoCommerce.SecurityPosture.Data.Services;

public class UxMetricsService(SecurityPostureDbContext db) : IUxMetricsService
{
    /// <summary>How many events one call records at most.</summary>
    private const int MaxEventsPerBatch = 200;

    /// <summary>Longest event target kept; a longer one is cut.</summary>
    private const int MaxTargetLength = 500;

    private static readonly Dictionary<string, (int Desktop, int Phone)> _budgets = new()
    {
        ["T1"] = (1, 2), ["T2"] = (4, 5), ["T3"] = (3, 4), ["T4"] = (3, 3), ["T5"] = (4, 5),
        ["T6"] = (3, 4), ["T7"] = (4, 5), ["T8"] = (3, 4), ["T9"] = (5, 6), ["T10"] = (2, 3),
    };

    public async Task RecordAsync(IList<UxEvent> events)
    {
        foreach (var e in events.Take(MaxEventsPerBatch))
        {
            db.UxEvents.Add(new UxEventEntity
            {
                Id = Guid.NewGuid().ToString("N"), SessionId = e.SessionId, UserName = e.UserName, Persona = e.Persona, TaskId = e.TaskId,
                Iteration = e.Iteration, ScenarioId = e.ScenarioId, Device = e.Device, Channel = e.Channel ?? "ui", Type = e.Type,
                Target = e.Target?.Length > MaxTargetLength ? e.Target[..MaxTargetLength] : e.Target, CreatedDate = e.CreatedDate == default ? DateTime.UtcNow : e.CreatedDate,
            });
        }
        await db.SaveChangesAsync();
    }

    /// <summary>Per task, iteration, device and channel: clicks (or tool calls) and seconds between task-start and task-end.</summary>
    public async Task<IList<TaskMetric>> GetTaskMetricsAsync()
    {
        var events = await db.UxEvents.AsNoTracking().Where(x => x.TaskId != null).OrderBy(x => x.CreatedDate).ToListAsync();
        var runs = new List<(string Task, string Iteration, string Device, string Channel, int Clicks, double Seconds)>();
        foreach (var session in events.GroupBy(e => (e.SessionId, e.TaskId)))
        {
            var start = session.FirstOrDefault(e => e.Type == "task-start");
            var end = session.LastOrDefault(e => e.Type == "task-end");
            if (start is null || end is null)
            {
                continue;
            }
            var clicks = session.Count(e => e.Type is "click" or "tool-call" or "prompt" && e.CreatedDate >= start.CreatedDate && e.CreatedDate <= end.CreatedDate);
            runs.Add((session.Key.TaskId, start.Iteration, start.Device, start.Channel, clicks, (end.CreatedDate - start.CreatedDate).TotalSeconds));
        }
        return runs.GroupBy(r => (r.Task, r.Iteration, r.Device, r.Channel))
            .Select(g => new TaskMetric
            {
                TaskId = g.Key.Task, Iteration = g.Key.Iteration, Device = g.Key.Device, Channel = g.Key.Channel, Runs = g.Count(),
                AverageClicks = Math.Round(g.Average(r => r.Clicks), 1), AverageSeconds = Math.Round(g.Average(r => r.Seconds), 1),
                Budget = GetBudget(g.Key.Task, g.Key.Device),
            })
            .OrderBy(m => m.TaskId.Length).ThenBy(m => m.TaskId).ThenBy(m => m.Iteration).ToList();
    }

    private static int GetBudget(string taskId, string device)
    {
        if (!_budgets.TryGetValue(taskId, out var budget))
        {
            return 0;
        }
        return device == "phone" ? budget.Phone : budget.Desktop;
    }

    public async Task ResetAsync(string iteration)
    {
        var items = await db.UxEvents.Where(x => iteration == null || x.Iteration == iteration).ToListAsync();
        db.UxEvents.RemoveRange(items);
        await db.SaveChangesAsync();
    }
}

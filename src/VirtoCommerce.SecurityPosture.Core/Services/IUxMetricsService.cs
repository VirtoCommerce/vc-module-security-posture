using System.Collections.Generic;
using System.Threading.Tasks;
using VirtoCommerce.SecurityPosture.Core.Models;

namespace VirtoCommerce.SecurityPosture.Core.Services;

public interface IUxMetricsService
{
    Task RecordAsync(IList<UxEvent> events);
    Task<IList<TaskMetric>> GetTaskMetricsAsync();
    Task ResetAsync(string iteration);
}

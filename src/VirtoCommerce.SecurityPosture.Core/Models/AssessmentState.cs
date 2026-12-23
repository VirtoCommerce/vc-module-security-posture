namespace VirtoCommerce.SecurityPosture.Core.Models;

public enum AssessmentState
{
    Queued,
    Running,
    Completed,
    CompletedWithErrors,
    Skipped,
    Cancelled,
    Failed,
}

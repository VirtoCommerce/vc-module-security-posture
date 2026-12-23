using System.Collections.Generic;
using VirtoCommerce.SecurityPosture.Core.Models;

namespace VirtoCommerce.SecurityPosture.Core.Services;

public interface IRuleEvaluator
{
    IList<CheckResult> Evaluate(Control control, IDictionary<string, object> facts, ProfileOverride profileOverride);
    /// <summary>Compiles and runs a CEL expression; used by the custom rule editor's test run.</summary>
    (bool Valid, string Error, object Result) Test(string cel, IDictionary<string, object> facts, object item);
}

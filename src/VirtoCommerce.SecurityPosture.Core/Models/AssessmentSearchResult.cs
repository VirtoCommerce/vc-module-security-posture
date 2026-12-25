using VirtoCommerce.Platform.Core.Common;

namespace VirtoCommerce.SecurityPosture.Core.Models;

// Concrete search results: the generic GenericSearchResult<T> gets a schema name Swagger cannot validate.
public class AssessmentSearchResult : GenericSearchResult<Assessment>
{
}

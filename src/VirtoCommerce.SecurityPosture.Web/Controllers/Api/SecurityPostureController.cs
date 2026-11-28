using Microsoft.AspNetCore.Authorization;
using Microsoft.AspNetCore.Mvc;
using Permissions = VirtoCommerce.SecurityPosture.Core.ModuleConstants.Security.Permissions;

namespace VirtoCommerce.SecurityPosture.Web.Controllers.Api;

[Authorize]
[Route("api/security-posture")]
public class SecurityPostureController : Controller
{
    // GET: api/security-posture
    /// <summary>
    /// Get message
    /// </summary>
    /// <remarks>Return "Hello world!" message</remarks>
    [HttpGet]
    [Route("")]
    [Authorize(Permissions.Read)]
    public ActionResult<string> Get()
    {
        return Ok(new { result = "Hello world!" });
    }
}

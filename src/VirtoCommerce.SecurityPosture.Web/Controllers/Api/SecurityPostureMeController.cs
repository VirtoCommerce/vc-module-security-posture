using System.Threading.Tasks;
using Microsoft.AspNetCore.Authorization;
using Microsoft.AspNetCore.Mvc;
using VirtoCommerce.Platform.Core.Security;
using VirtoCommerce.Platform.Core.Settings;
using VirtoCommerce.SecurityPosture.Core;
using Permissions = VirtoCommerce.SecurityPosture.Core.ModuleConstants.Security.Permissions;

namespace VirtoCommerce.SecurityPosture.Web.Controllers.Api;

/// <summary>What Security Posture remembers about the signed-in person, in their platform user profile.</summary>
[Route("api/security-posture/me")]
[Authorize(Permissions.Access)]
public class SecurityPostureMeController(ISettingsManager settingsManager) : Controller
{
    [HttpGet]
    public async Task<ActionResult<SecurityPostureMe>> Get()
    {
        var userId = User.GetUserId();
        if (string.IsNullOrEmpty(userId))
        {
            return Unauthorized();
        }
        var tour = await settingsManager.GetObjectSettingAsync(ModuleConstants.Settings.UserProfile.TourTaken.Name, ModuleConstants.Settings.UserProfile.ObjectType, userId);
        return Ok(new SecurityPostureMe { TourTaken = tour?.Value is true || (tour?.Value is string text && bool.TryParse(text, out var taken) && taken) });
    }

    /// <summary>The person took the tour or turned it down: it isn't offered again, on any browser.</summary>
    [HttpPut("tour")]
    public async Task<ActionResult> SetTourTaken()
    {
        var userId = User.GetUserId();
        if (string.IsNullOrEmpty(userId))
        {
            return Unauthorized();
        }
        await settingsManager.SaveObjectSettingsAsync(
        [
            new ObjectSettingEntry(ModuleConstants.Settings.UserProfile.TourTaken) { ObjectType = ModuleConstants.Settings.UserProfile.ObjectType, ObjectId = userId, Value = true },
        ]);
        return NoContent();
    }
}

public class SecurityPostureMe
{
    public bool TourTaken { get; set; }
}

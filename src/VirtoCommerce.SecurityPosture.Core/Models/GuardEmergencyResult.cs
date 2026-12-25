namespace VirtoCommerce.SecurityPosture.Core.Models;

/// <summary>The answer of the emergency stop: access revoked, access requests rejected, backoffice users signed out.</summary>
public class GuardEmergencyResult
{
    public int AccessRevoked { get; set; }
    public int RequestsRejected { get; set; }
    public int SignedOut { get; set; }
    /// <summary>
    /// Minutes an access token already given out keeps working: 0 when the platform checks every token against the
    /// database (Authorization:EnablePersistentStorageTokenValidation), else the access token lifetime. Refresh tokens
    /// and browser sessions end at once either way.
    /// </summary>
    public int AccessTokensEndInMinutes { get; set; }
}

namespace VirtoCommerce.SecurityPosture.Core.Models;

/// <summary>A back-office user as the recipients see them: only what deciding who gets an email needs.</summary>
public class NotificationPerson
{
    public string UserName { get; set; }
    public string Email { get; set; }
    public bool IsAdministrator { get; set; }
    public bool IsLocked { get; set; }
    public bool IsOfficer { get; set; }
    public bool IsApprover { get; set; }
}

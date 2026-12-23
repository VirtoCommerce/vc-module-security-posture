namespace VirtoCommerce.SecurityPosture.Core.Models;

public class RemediationAction
{
    /// <summary>setSetting, setObjectSetting, deactivateApiKey, lockUser.</summary>
    public string Type { get; set; }
    public string Name { get; set; }
    public string ObjectType { get; set; }
    public object Value { get; set; }
}

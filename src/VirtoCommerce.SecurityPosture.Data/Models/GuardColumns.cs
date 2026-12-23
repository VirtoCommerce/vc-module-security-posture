namespace VirtoCommerce.SecurityPosture.Data.Models;

/// <summary>Column lengths of the guard tables.</summary>
internal static class GuardColumns
{
    public const int Code = 32;
    public const int Operation = 64;
    public const int Id = 128;
    public const int Name = 256;
    public const int Title = 512;
    public const int Summary = 1024;
    public const int Comment = 2048;

    // the context comes from requests: long values are cut to the column, never rejected
    public static string Truncate(string value, int length) => value is null || value.Length <= length ? value : value[..length];
}

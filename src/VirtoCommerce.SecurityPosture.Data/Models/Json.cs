using System.Text.Json;
using System.Text.Json.Serialization;

namespace VirtoCommerce.SecurityPosture.Data.Models;

internal static class Json
{
    public static readonly JsonSerializerOptions Options = new(JsonSerializerDefaults.Web)
    {
        Converters = { new JsonStringEnumConverter() },
    };

    public static string Write<T>(T value) => value is null ? null : JsonSerializer.Serialize(value, Options);

    public static T Read<T>(string json) where T : new()
    {
        if (string.IsNullOrEmpty(json))
        {
            return new T();
        }
        return JsonSerializer.Deserialize<T>(json, Options) ?? new T();
    }
}

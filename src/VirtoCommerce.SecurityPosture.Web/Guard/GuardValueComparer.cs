using System;
using System.Collections;
using System.Globalization;
using System.Linq;
using System.Text.Json;
using Newtonsoft.Json.Linq;

namespace VirtoCommerce.SecurityPosture.Web.Guard;

/// <summary>
/// Compares a posted setting value with the stored one. Clients post whole setting groups, mostly unchanged and with
/// other CLR types than the stored ones (long for int, strings for dates), so only real changes count.
/// </summary>
public static class GuardValueComparer
{
    public static bool SameValue(object posted, object stored)
    {
        var a = Unwrap(posted);
        var b = Unwrap(stored);
        if (TryAsDate(a, out var dateA) && TryAsDate(b, out var dateB) && (a is DateTime or DateTimeOffset || b is DateTime or DateTimeOffset))
        {
            return dateA == dateB;
        }
        return string.Equals(Normalize(a), Normalize(b), StringComparison.OrdinalIgnoreCase);
    }

    private static object Unwrap(object value) => value switch
    {
        JValue jValue => jValue.Value,
        JsonElement { ValueKind: JsonValueKind.String } element => element.GetString(),
        JsonElement { ValueKind: JsonValueKind.Null or JsonValueKind.Undefined } => null,
        _ => value,
    };

    private static string Normalize(object value) => value switch
    {
        null => string.Empty,
        string text => text,
        JsonElement element => element.ToString(),
        IEnumerable items => string.Join(",", items.Cast<object>().Select(x => Normalize(Unwrap(x)))),
        IFormattable formattable => formattable.ToString(null, CultureInfo.InvariantCulture),
        _ => value.ToString(),
    };

    private static bool TryAsDate(object value, out DateTime utc)
    {
        switch (value)
        {
            case DateTime dateTime:
                utc = dateTime.Kind == DateTimeKind.Local ? dateTime.ToUniversalTime() : DateTime.SpecifyKind(dateTime, DateTimeKind.Utc);
                return true;
            case DateTimeOffset offset:
                utc = offset.UtcDateTime;
                return true;
            case string text when DateTimeOffset.TryParse(text, CultureInfo.InvariantCulture, DateTimeStyles.AssumeUniversal, out var parsed):
                utc = parsed.UtcDateTime;
                return true;
            default:
                utc = default;
                return false;
        }
    }
}

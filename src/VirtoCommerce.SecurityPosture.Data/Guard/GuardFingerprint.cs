using System;
using System.Collections;
using System.Collections.Generic;
using System.IO;
using System.Linq;
using System.Security.Cryptography;
using System.Text;
using System.Text.Json;
using VirtoCommerce.SecurityPosture.Core.Models;
using VirtoCommerce.SecurityPosture.Data.Services;

namespace VirtoCommerce.SecurityPosture.Data.Guard;

/// <summary>
/// The fingerprint of an operation: SHA-256 of actor, operation, target and the new state as canonical JSON (keys sorted).
/// A permit lets through only the operation whose fingerprint matches the approved request.
/// </summary>
public static class GuardFingerprint
{
    public static string Compute(GuardContext context)
    {
        var actor = (context.Actor ?? string.Empty).ToLowerInvariant();
        var text = $"{actor}|{context.Operation}|{context.TargetKey}|{CanonicalJson(context.New)}";
        return Convert.ToHexStringLower(SHA256.HashData(Encoding.UTF8.GetBytes(text)));
    }

    /// <summary>JSON with object keys in ordinal order, so equal states give equal text whatever order the keys came in.</summary>
    public static string CanonicalJson(IDictionary<string, object> value)
    {
        var normalized = FactJson.Normalize(value ?? new Dictionary<string, object>());
        using var stream = new MemoryStream();
        using (var writer = new Utf8JsonWriter(stream))
        {
            Write(writer, normalized);
        }
        return Encoding.UTF8.GetString(stream.ToArray());
    }

    private static void Write(Utf8JsonWriter writer, object value)
    {
        switch (value)
        {
            case null:
                writer.WriteNullValue();
                break;
            case IDictionary<string, object> map:
                writer.WriteStartObject();
                foreach (var key in map.Keys.Order(StringComparer.Ordinal))
                {
                    writer.WritePropertyName(key);
                    Write(writer, map[key]);
                }
                writer.WriteEndObject();
                break;
            case string s:
                writer.WriteStringValue(s);
                break;
            case IEnumerable items:
                writer.WriteStartArray();
                foreach (var item in items)
                {
                    Write(writer, item);
                }
                writer.WriteEndArray();
                break;
            default:
                JsonSerializer.Serialize(writer, value);
                break;
        }
    }
}

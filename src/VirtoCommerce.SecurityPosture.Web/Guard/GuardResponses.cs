using System;
using System.Collections.Generic;
using System.Globalization;
using System.Text.Json;
using System.Threading.Tasks;
using Microsoft.AspNetCore.Http;
using Microsoft.AspNetCore.Mvc;
using VirtoCommerce.SecurityPosture.Core.Models;

namespace VirtoCommerce.SecurityPosture.Web.Guard;

/// <summary>The answers of a stopped request: 403 problem+json, the OpenID error of the token endpoint, 429.</summary>
public static class GuardResponses
{
    public const string ProblemContentType = "application/problem+json";
    public const string JsonContentType = "application/json";
    public const string ProblemType = "https://docs.virtocommerce.org/security-posture/guard";
    public const string ProblemTitle = "Stopped by Security Guard";
    public const string RateLimitTitle = "Too many requests";
    public const string RateLimitMessage = "Too many requests. Security Guard limits this operation; try again later.";
    public const string UnavailableTitle = "Security Guard couldn't check this change";
    public const string UnavailableMessage = "Security Guard couldn't check this change, so in Protect it wasn't made. Try again in a moment; if it keeps failing, check the platform log.";
    public const string AccessDenied = "access_denied";
    public const string RetryAfterHeader = "Retry-After";

    private static readonly JsonSerializerOptions JsonOptions = new()
    {
        DefaultIgnoreCondition = System.Text.Json.Serialization.JsonIgnoreCondition.WhenWritingNull,
    };

    /// <summary>The problem document of a decision that stops the operation.</summary>
    public static IDictionary<string, object> Problem(GuardDecision decision, GuardContext context)
    {
        var message = string.IsNullOrEmpty(decision.Message) ? DefaultMessage(decision, context) : decision.Message;
        return new Dictionary<string, object>
        {
            ["type"] = ProblemType,
            ["title"] = ProblemTitle,
            ["status"] = StatusCodes.Status403Forbidden,
            ["detail"] = message,
            ["message"] = message,
            ["action"] = decision.Action.ToString(),
            ["rule"] = decision.RuleId,
            ["requestId"] = decision.RequestId,
            ["requestNumber"] = decision.RequestNumber,
            ["mode"] = decision.Mode.ToString(),
        };
    }

    /// <summary>A refusal that needs no rule (the guard's own settings through the settings API).</summary>
    public static IDictionary<string, object> Refusal(string message, GuardMode mode) => new Dictionary<string, object>
    {
        ["type"] = ProblemType,
        ["title"] = ProblemTitle,
        ["status"] = StatusCodes.Status403Forbidden,
        ["detail"] = message,
        ["message"] = message,
        ["action"] = nameof(GuardAction.Block),
        ["mode"] = mode.ToString(),
    };

    /// <summary>Protect couldn't check a risky change (its state couldn't be read, the evaluation failed), so it didn't run.</summary>
    public static IDictionary<string, object> Unavailable(GuardMode mode) => new Dictionary<string, object>
    {
        ["type"] = ProblemType,
        ["title"] = UnavailableTitle,
        ["status"] = StatusCodes.Status503ServiceUnavailable,
        ["detail"] = UnavailableMessage,
        ["message"] = UnavailableMessage,
        ["mode"] = mode.ToString(),
    };

    public static IDictionary<string, object> RateLimited(GuardMode mode) => new Dictionary<string, object>
    {
        ["type"] = ProblemType,
        ["title"] = RateLimitTitle,
        ["status"] = StatusCodes.Status429TooManyRequests,
        ["detail"] = RateLimitMessage,
        ["message"] = RateLimitMessage,
        ["mode"] = mode.ToString(),
    };

    public static ContentResult ToResult(IDictionary<string, object> problem) => new()
    {
        StatusCode = problem["status"] is int status ? status : StatusCodes.Status403Forbidden,
        ContentType = ProblemContentType,
        Content = Serialize(problem),
    };

    public static string Serialize(object value) => JsonSerializer.Serialize(value, JsonOptions);

    public static Task WriteAsync(HttpResponse response, int statusCode, string contentType, object body)
    {
        response.StatusCode = statusCode;
        response.ContentType = contentType;
        return response.WriteAsync(Serialize(body));
    }

    public static Task WriteProblemAsync(HttpResponse response, IDictionary<string, object> problem) =>
        WriteAsync(response, problem["status"] is int status ? status : StatusCodes.Status403Forbidden, ProblemContentType, problem);

    /// <summary>The token endpoint answers in the OpenID error format clients understand.</summary>
    public static Task WriteOpenIdErrorAsync(HttpResponse response, string description) =>
        WriteAsync(response, StatusCodes.Status400BadRequest, JsonContentType, new Dictionary<string, object>
        {
            ["error"] = AccessDenied,
            ["error_description"] = description,
        });

    public static void SetRetryAfter(HttpResponse response, TimeSpan retryAfter)
    {
        var seconds = Math.Max(1, (int)Math.Ceiling(retryAfter.TotalSeconds));
        response.Headers[RetryAfterHeader] = seconds.ToString(CultureInfo.InvariantCulture);
    }

    private static string DefaultMessage(GuardDecision decision, GuardContext context)
    {
        var what = context?.Summary ?? context?.Operation ?? "This operation";
        if (decision.Action == GuardAction.RequireApproval)
        {
            var request = string.IsNullOrEmpty(decision.RequestNumber) ? "A request" : $"Request {decision.RequestNumber}";
            return $"{what} needs access. {request} for access is waiting in Security › Approvals; repeat the change after it is approved.";
        }
        return $"{what} is blocked by Security Guard.";
    }
}

using System;
using System.Collections.Generic;
using System.Linq;
using System.Net.Mail;
using System.Threading.Tasks;
using VirtoCommerce.Platform.Core.Settings;
using VirtoCommerce.SecurityPosture.Core.Models;
using VirtoCommerce.SecurityPosture.Core.Services;
using NotificationSettings = VirtoCommerce.SecurityPosture.Core.ModuleConstants.Settings.Notifications;

namespace VirtoCommerce.SecurityPosture.Data.Notifications;

/// <inheritdoc />
public class NotificationRecipientService(INotificationPeopleDirectory directory, ISettingsManager settings, ISecurityMailer mailer)
    : INotificationRecipientService
{
    private static readonly char[] _separators = [',', ';', ' ', '\n', '\r', '\t'];

    public async Task<IList<NotificationRecipient>> GetRecipientsAsync(NotificationAudience audience, string exceptUserName = null, bool includeAdditional = true)
    {
        var people = await directory.GetPeopleAsync();
        var additional = includeAdditional
            ? ParseAddresses(await settings.GetValueAsync<string>(NotificationSettings.AdditionalRecipients))
            : [];
        return Choose(people, audience, exceptUserName, additional);
    }

    public async Task<NotificationsStatus> GetStatusAsync() => new()
    {
        Available = mailer.IsAvailable,
        Enabled = await settings.GetValueAsync<bool>(NotificationSettings.Enabled),
        Recipients = await GetRecipientsAsync(NotificationAudience.OfficersAndApprovers),
    };

    /// <summary>
    /// The people of the audience (administrators while nobody holds its role), then the extra addresses. One entry per
    /// address: an address of the settings that belongs to a user joins that user's entry, and a locked user gets nothing.
    /// </summary>
    public static IList<NotificationRecipient> Choose(IList<NotificationPerson> people, NotificationAudience audience, string exceptUserName, IList<string> additional)
    {
        var byEmail = new Dictionary<string, NotificationRecipient>(StringComparer.OrdinalIgnoreCase);
        foreach (var (person, sources) in ChoosePeople(people, audience).Where(x => !IsSameUser(x.Person.UserName, exceptUserName)))
        {
            AddSources(Recipient(byEmail, person.Email, person.UserName), sources);
        }

        foreach (var email in additional)
        {
            var owner = people.FirstOrDefault(p => string.Equals(p.Email, email, StringComparison.OrdinalIgnoreCase));
            // a locked account doesn't get security emails, and the person a request is about doesn't approve it
            if (owner is null || !(owner.IsLocked || IsSameUser(owner.UserName, exceptUserName)))
            {
                AddSources(Recipient(byEmail, email, owner?.UserName), [NotificationRecipientSources.Setting]);
            }
        }

        return byEmail.Values.OrderBy(r => r.UserName is null).ThenBy(r => r.UserName ?? r.Email, StringComparer.OrdinalIgnoreCase).ToList();
    }

    /// <summary>The people of the audience with why they get it; administrators while nobody of the audience is there.</summary>
    private static List<(NotificationPerson Person, IList<string> Sources)> ChoosePeople(IList<NotificationPerson> people, NotificationAudience audience)
    {
        var active = people.Where(p => !p.IsLocked && IsAddress(p.Email)).ToList();
        var chosen = active
            .Select(p => (Person: p, Sources: (IList<string>)RoleSources(p, audience)))
            .Where(x => x.Sources.Count > 0)
            .ToList();
        return chosen.Count > 0
            ? chosen
            : active.Where(p => p.IsAdministrator).Select(p => (Person: p, Sources: (IList<string>)[NotificationRecipientSources.Administrator])).ToList();
    }

    private static NotificationRecipient Recipient(Dictionary<string, NotificationRecipient> byEmail, string email, string userName)
    {
        if (!byEmail.TryGetValue(email, out var recipient))
        {
            byEmail[email] = recipient = new NotificationRecipient { UserName = userName, Email = email };
        }
        return recipient;
    }

    private static void AddSources(NotificationRecipient recipient, IEnumerable<string> sources)
    {
        foreach (var source in sources.Where(s => !recipient.Sources.Contains(s)))
        {
            recipient.Sources.Add(source);
        }
    }

    private static List<string> RoleSources(NotificationPerson person, NotificationAudience audience)
    {
        var sources = new List<string>();
        if (person.IsOfficer && audience is NotificationAudience.Officers or NotificationAudience.OfficersAndApprovers)
        {
            sources.Add(NotificationRecipientSources.Officer);
        }
        if (person.IsApprover && audience is NotificationAudience.Approvers or NotificationAudience.OfficersAndApprovers)
        {
            sources.Add(NotificationRecipientSources.Approver);
        }
        return sources;
    }

    private static bool IsSameUser(string userName, string other) =>
        !string.IsNullOrEmpty(other) && string.Equals(userName, other, StringComparison.OrdinalIgnoreCase);

    /// <summary>The addresses of the setting: separated by commas, semicolons or spaces; anything that isn't an address is skipped.</summary>
    public static IList<string> ParseAddresses(string value) =>
        (value ?? string.Empty).Split(_separators, StringSplitOptions.RemoveEmptyEntries | StringSplitOptions.TrimEntries)
            .Where(IsAddress)
            .Distinct(StringComparer.OrdinalIgnoreCase)
            .ToList();

    public static bool IsAddress(string value) =>
        !string.IsNullOrWhiteSpace(value) && MailAddress.TryCreate(value, out var address) && string.Equals(address.Address, value.Trim(), StringComparison.OrdinalIgnoreCase);
}

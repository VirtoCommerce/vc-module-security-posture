# Security emails

Security Posture emails the people who look after security: new Critical and High findings, changes Security Guard stopped, emergency access, requests that wait for an approver, and a daily and a weekly digest. The emails go through the Notifications module and its email gateway (SMTP, SendGrid or Microsoft Graph). Without the Notifications module nothing is sent and everything else works as before.

![A findings email](media/notifications/findings-email.png)

## What is sent, and when

| Email | When | Who |
|---|---|---|
| New findings to fix | Right after an assessment that opened Critical or High findings, or found them again (one email per assessment) | Security officers |
| Security Guard stopped a change | Protect stopped a risky change. The same person under the same rule again within 15 minutes is counted in the daily digest instead of another email | Security officers and approvers |
| Emergency access was used | Someone gave themself emergency access without a second person | Security officers and approvers |
| An access request waits for your approval | Someone asked for temporary operator access | Approvers, never the person who asked |
| A request to leave Protect waits for your approval | Someone asked to take Security Guard out of Protect | Approvers, never the person who asked |
| Daily digest | `SecurityPosture.Notifications.DailyDigest.Cron` (08:00 UTC): new Medium findings of the last day and, in Protect, what Security Guard stopped and let through | Security officers and approvers |
| Weekly digest | `SecurityPosture.Notifications.WeeklyDigest.Cron` (Monday 08:00 UTC), in Observe only: what Security Guard recorded and what Protect would have stopped. Permanent operators and trusted integrations don't count: Protect lets them through | Security officers and approvers |

Nothing is sent when there is nothing to say: a digest without findings and without guard events isn't sent.

![A daily digest](media/notifications/digest-email.png)

## Who receives them

1. **The people with the module's roles.** Security officers are the users whose roles hold `security-posture:manage`; approvers hold `security-posture:approve`. Only Backoffice users with an email address who aren't locked out.
2. **Administrators, while nobody holds the role.** On a new installation nobody has the roles yet, so the administrators receive the emails. Once someone holds the role, administrators get them only through a role of their own.
3. **The addresses in `SecurityPosture.Notifications.AdditionalRecipients`,** such as a security team's shared mailbox. One email per address: an address that belongs to a user joins that user's email, and a locked user's address gets nothing. Requests waiting for approval never go to these addresses, only to approvers.

The setup on the **Security posture** home (stage **Second person**, task **Security emails**) lists who receives them and has **Send a test email**: an example findings email to all of them.

## Which environment sent it

With many installations the subject starts with the environment, and a band in its color tops the email, the same way the environment ribbon marks the back office:

- **Name and color**: `VirtoCommerce:PlatformUI:EnvironmentBanner:Name` and `ThemePreset`, the ribbon's own configuration. Without a name, the label comes from the theme (Production, UAT, QA, Development, Demo), followed by the back office host: `[Production · admin.eu-shop.com] Security: 2 Critical and 3 High findings to fix`.
- **The theme** follows the ribbon's rules on the name and the host (`prod`, `localhost` or `dev`, `qa` or `test`, `stage` or `uat`, `demo`). When they don't tell it, `ASPNETCORE_ENVIRONMENT` does, so an email from production is always red and says so.
- **The back office address** for the buttons and the host in the label: `SecurityPosture:Notifications:BackofficeUrl` in the server configuration, else the setting `SecurityPosture.Notifications.BackofficeUrl`. Without one the emails have no links. Prefer the configuration key: a database copied from production to staging keeps its settings, and its emails would link to production.

![An emergency access email](media/notifications/guard-email.png)

## Settings

| Setting | Default | What it does |
|---|---|---|
| `SecurityPosture.Notifications.Enabled` | `true` | Turns the security emails on or off |
| `SecurityPosture.Notifications.AdditionalRecipients` | empty | Addresses besides the people with the roles, separated by commas |
| `SecurityPosture.Notifications.MinSeverity` | `Medium` | `Critical`, `High` or `Medium`: the lowest severity of a new finding that is emailed (Critical and High at once, Medium in the daily digest) |
| `SecurityPosture.Notifications.DailyDigest.Cron` | `0 8 * * *` | When the daily digest is sent, cron in UTC |
| `SecurityPosture.Notifications.WeeklyDigest.Cron` | `0 8 * * 1` | When the weekly digest is sent in Observe, cron in UTC |
| `SecurityPosture.Notifications.BackofficeUrl` | empty | The back office address for the links, such as `https://admin.example.com`; the configuration key `SecurityPosture:Notifications:BackofficeUrl` takes precedence |

In Protect these settings are Security Guard's own (VC-GUARD-014): turning the emails off or adding an address needs an operator, so nobody can quietly silence the alerts or send them elsewhere.

## Templates

Three notification types, editable in **Settings › Notifications** like any other: `SecurityPostureFindingsEmailNotification`, `SecurityPostureGuardEmailNotification` and `SecurityPostureDigestEmailNotification`. The templates read one object, `mail`; turning a type off there stops that email.

The default templates follow email HTML practice: table layout, 600 px, inline styles, no scripts or external CSS, a hidden preheader, light and dark color schemes, system fonts and a button that is a styled link. Every value is escaped. The emails never contain passwords, keys, request bodies, IP addresses or sign-in links.

## Limits

- English templates only.
- A default layout set in the Notifications module wraps these emails too.
- The Notifications module's `date` filter returns its input unchanged; the emails get their dates as text (`23 Dec 2026, 12:00 UTC`).
- One block email per rule and person in 15 minutes, and one email per guard request state, are remembered per platform instance: after a restart one may come twice.
- Chat channels (Teams, Slack) aren't built in: forward `FindingStateChangedEvent` and `GuardDecisionEvent` with the Webhooks module.

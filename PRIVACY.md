# Keyrook ShipGate privacy policy

_Last updated: December 9, 2026_

This policy explains what data the Keyrook ShipGate app ("ShipGate", "the app") processes and stores when it is installed on an Atlassian Cloud site. It is provided by Keyrook (BRICK IT ALL LLC) ("Keyrook", "we", "us").

Contact: [hello@keyrook.com](mailto:hello@keyrook.com) or <https://keyrook.com/contact/>

## In short

- ShipGate is an Atlassian Forge app. It runs only on Atlassian's infrastructure, it stores data only in Atlassian's Forge hosted storage, and it sends no data to Keyrook or to any other third party.
- ShipGate **never stores a secret value**. For each credential it detects, it stores a masked preview (for example `ghp_****2O4o`) and a keyed fingerprint that cannot be turned back into the secret.
- The only personal data ShipGate stores is **Atlassian account IDs**, to record who rotated or dismissed a secret, who requested, approved, denied, revoked or used a release gate, who posted a sanitized comment, and who last changed a project's ShipGate policy.

## What ShipGate reads

To scan for secrets and calculate release readiness, ShipGate reads the following through Atlassian APIs, with the permissions of the user who triggers the action or of the app:

- Jira work items: summary, description, comments, status, assignee, project, and links to other work items and to Confluence pages.
- Confluence pages: title and content of pages that are scanned or linked from a work item.
- Teamwork Graph: owners and creators of linked Confluence pages, pull requests linked to a work item, and the assignee's aggregate assigned work-item count (owner workload).
- Your accessible Jira projects list and `BROWSE_PROJECTS` permissions, to scope project metrics and configure the ShipGate dashboard gadget.
- Your project permissions, to check whether you may approve a release gate.

ShipGate processes this content in memory while the scan, evaluation, workflow validation, or pre-paste sanitization runs. Text submitted to the **Pre-paste sanitizer** tab or the `sanitize-before-post` Rovo/MCP action is scrubbed in memory only and is never stored or logged. ShipGate does not keep copies of raw content, except for the items listed in the next section.

## What ShipGate stores

ShipGate stores the following in the app's Forge hosted storage for your site's installation:

| Record | Contents |
|---|---|
| Work item scan | Work item key and ID, project key, the summary with any secrets redacted, scan time, and the findings |
| Confluence page scan | Page ID, the title with any secrets redacted, scan time, and the findings |
| Finding | Detector and severity, location (for example "description, line 4"), masked preview, keyed fingerprint, status, first and last seen times, and, once resolved, the rotation or dismissal time, redacted dismissal reason, and the **account ID** of the person who marked it rotated or dismissed |
| Release gate request | Work item key, scope, requested lifetime and uses, a hash of the risk context, the time, and the requester's **account ID** |
| Release gate | The same fields, plus the approver's **account ID**, a zero-secret approval snapshot (open finding keys and blocker keys for drift diffing), a cryptographic signature, the number of uses, and, if revoked, the time, the revoker's **account ID** and the reason they typed |
| Audit event | Time, event type, the **account ID** of the person or agent that acted, work item key, gate ID, short details with any secrets redacted (such as a denial or revocation reason, or which policy settings changed), and hash-chain values |
| Project policy | The project's ShipGate settings (minimum score, runbook rule, auto-comment alert toggle, four-eyes separate-approver toggle, strict medium-blocking toggle, default gate lifetime and uses), when they last changed, and the **account ID** of the admin who changed them |
| Installation key | A random cryptographic key in Forge secret storage, used to compute fingerprints and sign gates |
| Personal data report state | The time of the last report to Atlassian (see below) and how many accounts it covered; no account IDs |

ShipGate does not store names, email addresses, avatars or other profile data. The app shows names and avatars by asking Atlassian for them when a page loads.

Free-text fields that people type, such as a revocation or denial reason, are passed through the same secret redactor before they are stored. Do not enter personal information in them.

## What ShipGate changes on your site

- It adds the label `shipgate-secret-alert` to a work item that has an open blocking finding, and automatically removes the label once all blocking secrets are rotated or dismissed.
- When a user clicks **Post clean comment** in the work item's **Sanitize & comment** tab, ShipGate scrubs credentials in memory and posts only the redacted comment as that user. Raw secrets are never written to Jira or stored.
- It writes a zero-secret issue property (`shipgate-readiness`) containing only the release verdict, numeric Ship Confidence score, open secret count, active gate count, and last-evaluated timestamp so Jira JQL can filter work items by release readiness. No raw secrets, masked previews, or account IDs are written to issue properties.
- If a project admin explicitly enables **Auto-comment alert on new leaks** in the project's **Policy** tab (off by default), ShipGate posts one redacted Jira comment with masked previews and rotation steps when a new high or critical secret is detected. Raw secret values are never written to comments.
- If an admin attaches a ShipGate workflow validator to a Jira workflow transition, Jira calls ShipGate to allow or block that transition according to project policy.
- When a user clicks **Create demo work item**, it creates one work item that contains synthetic, never-issued credentials.

It does not edit, delete or move other content.

## Where the data is stored

All stored data stays in Forge hosted storage. Atlassian states that this data "is held in the same location as the host Atlassian app, and moves with it when an admin migrates that app to another location" (Forge hosted storage data lifecycle). ShipGate qualifies for Atlassian's _Runs on Atlassian_ program: it uses only Atlassian-hosted compute and storage, and it does not send data outside Atlassian.

## Who can see it

- **Users of your site.** People who can open the ShipGate panel, right-sidebar context glance, project page, Jira dashboard gadget, or Confluence byline see the findings, scores, gates and audit trail for content they can access.
- **AI agents.** Rovo agents and MCP clients that a user connects to ShipGate act with that user's permissions. They receive the same masked results. They can request a release gate but cannot approve one. An external MCP client, such as a coding assistant, is governed by its own provider's terms and privacy policy.
- **Atlassian.** Once every 7 days, ShipGate sends Atlassian's personal data reporting API the account IDs it stores and when it first stored each one, as Atlassian requires (see below). It sends nothing else.
- **Keyrook.** We operate no servers and do not receive a copy of your data. If your site admin allows log access or analytics access for the app in Atlassian Administration, Atlassian may make Forge logs and app analytics available to us. ShipGate's own log lines contain short operational messages and counts only, never work item content, secrets or account IDs. Your admin can turn these options off at any time.

## How long it is kept

ShipGate keeps its records while the app is installed, so that the audit trail stays complete. When the app is uninstalled, Atlassian states that "Forge hosted storage retains data for 28 days after uninstallation". After that the data is deleted according to Atlassian's data retention policies.

Your site admin can remove all ShipGate data by uninstalling the app.

## Account closure and personal data requests

ShipGate follows Atlassian's personal data reporting process for Forge apps. A scheduled job runs once a day and, at most once every 7 days, reports the account IDs ShipGate stores. When Atlassian answers that an account was closed, ShipGate erases that ID in the same run:

- Every stored copy of the ID is replaced with the placeholder `erased-account`, shown as "Closed account".
- Audit events keep their place in the hash chain. ShipGate can still check that they link to each other, but it can no longer recompute an erased event's own hash.
- A release gate approved by the closed account is revoked if it is still in force, because its signature names the approver.
- The audit trail records how many records were updated, without the ID.

If a report fails, the next day's run tries again. If you want account IDs about you removed sooner, contact your site admin or us at the address above. Your admin can also remove all ShipGate data by uninstalling the app.

## Changes to this policy

We will update the date at the top when this policy changes. Material changes will be noted in the app's release notes.

## Contact

Email [hello@keyrook.com](mailto:hello@keyrook.com), or visit <https://keyrook.com/contact/>.

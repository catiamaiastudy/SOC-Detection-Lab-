# Windows Logging & Endpoint Investigation

## Overview

This investigation focused on analyzing Windows security and endpoint telemetry to reconstruct suspicious activity across authentication, account management, process execution, file activity, network communication, and PowerShell usage.

The objective was not to identify isolated indicators, but to correlate multiple Windows and Sysmon events to understand the sequence of activity and determine how an initial compromise could lead to persistence and subsequent endpoint activity.

The investigation used:

- Windows Security Event Logs
- Sysmon telemetry
- Windows Event Viewer
- PowerShell PSReadLine history
- Event correlation using Logon IDs, processes, users, timestamps, and network activity

---

## Investigation Workflow

The investigation followed the activity across several stages:

Authentication failures  
↓  
Successful remote authentication  
↓  
Session correlation  
↓  
Account creation  
↓  
Privilege assignment  
↓  
Process execution  
↓  
File activity  
↓  
Network and DNS activity  
↓  
PowerShell investigation

Rather than treating each event independently, the goal was to reconstruct the activity as a connected timeline.

---

## 1. Authentication Analysis

The investigation started with the Windows Security log.

Repeated authentication failures were identified using:

**Event ID 4625 — Failed Logon**

A single failed authentication is common and does not necessarily indicate malicious activity.

Therefore, I looked for:

- Multiple failed authentications within a short time window
- Repeated attempts against the same account
- Common source network information
- A successful authentication occurring after the failures

This pattern can indicate password guessing or brute-force activity.

A subsequent event was identified:

**Event ID 4624 — Successful Logon**

The successful authentication was then analyzed to determine the type of access.

The event contained:

**Logon Type 10 — RemoteInteractive**

This is associated with remote interactive sessions such as Remote Desktop.

### Analyst Reasoning

A successful logon immediately following repeated failed attempts is significantly more interesting than either event in isolation.

The combination of:

`4625 → repeated failures`

followed by:

`4624 → successful remote authentication`

provided evidence that the authentication activity required further investigation.

---

## 2. Session Correlation Using Logon ID

The successful authentication event contained a **Logon ID** associated with the newly created session.

Instead of investigating later events independently, I used this identifier to correlate subsequent activity with the authenticated session.

Conceptually:

`Failed Logons → Successful RDP Logon → Logon ID`

The Logon ID became a pivot point for the rest of the investigation.

### Why This Matters

IP addresses and usernames alone may not provide enough context when multiple users or sessions are active.

A Logon ID can help associate activity with a specific authenticated session and reconstruct what occurred after access was obtained.

---

## 3. Account Creation and Persistence

After identifying the suspicious remote session, I investigated account-management activity.

The following event was relevant:

**Event ID 4720 — A user account was created**

Account creation shortly after suspicious remote access can indicate an attempt to establish persistence.

I then examined group membership changes using:

**Event ID 4732 — A member was added to a security-enabled local group**

The investigation showed that the newly created account was added to groups providing additional system access.

The important correlation was that the account-management events were associated with the same suspicious session identified during the authentication analysis.

### Analyst Reasoning

Creating an account alone is not necessarily malicious.

However, the sequence:

`Suspicious remote login`

→ `New account creation`

→ `Privileged group membership changes`

significantly increases the likelihood that the account was created as a persistence mechanism.

---

## 4. Sysmon Process Analysis

Windows Security logs provided authentication and account-management visibility, but additional endpoint telemetry was required to understand what was executed.

Sysmon was used for this stage.

The primary event was:

**Sysmon Event ID 1 — Process Create**

Process creation events provide useful context including:

- Process image
- Command line
- Process ID
- Process GUID
- Parent process
- Parent command line
- User context
- File hashes

This information allows the analyst to reconstruct process relationships and identify suspicious execution chains.

### Process Trees

Parent-child relationships were particularly useful.

Instead of asking only:

> What process executed?

I also considered:

> What launched it?

For example:

`Browser`

→ `Downloaded executable`

→ `System utility`

This relationship provides substantially more context than analyzing each process independently.

---

## 5. Downloaded File Investigation

Process telemetry indicated that a file located in a user's Downloads directory was executed.

To investigate the origin of the file, I examined:

**Sysmon Event ID 15 — FileCreateStreamHash**

This event can provide visibility into NTFS Alternate Data Streams, including:

`Zone.Identifier`

Windows may create this stream for files obtained from external sources such as web browsers.

The associated metadata can contain information about the origin of a downloaded file.

This allowed the investigation to associate:

`Browser`

→ `Downloaded file`

→ `Download source`

without relying only on browser history.

### Analyst Reasoning

The presence of an executable in a Downloads directory is not enough to classify it as malicious.

Correlating the process that interacted with the file, its download metadata, execution, and subsequent activity provides much stronger evidence.

---

## 6. File System Activity

Additional file activity was investigated using:

**Sysmon Event ID 11 — File Create**

File creation telemetry can help identify files written by suspicious processes and potential persistence artifacts.

The key fields include:

- Image
- TargetFilename
- ProcessId
- ProcessGuid
- User

By correlating the process responsible for creating a file with previous process activity, it is possible to determine whether the file belongs to the same execution chain.

---

## 7. Network Activity

Process execution alone does not show whether a suspicious process communicated externally.

For this, I used:

**Sysmon Event ID 3 — Network Connection**

Relevant fields include:

- Image
- SourceIp
- SourcePort
- DestinationIp
- DestinationPort
- DestinationHostname
- ProcessId
- ProcessGuid

This telemetry can associate a network connection directly with the process responsible for creating it.

That is particularly useful when investigating potential Command & Control (C2) activity.

---

## 8. DNS Analysis

Network connections were further correlated with DNS activity using:

**Sysmon Event ID 22 — DNS Query**

DNS telemetry helps identify which domain names were queried by processes on the endpoint.

This allowed the investigation to correlate:

`Process`

→ `DNS query`

→ `Destination infrastructure`

→ `Network connection`

This is stronger than analyzing an IP address alone because it provides additional context about the infrastructure the process attempted to reach.

---

## 9. PowerShell History Analysis

The final stage examined PowerShell command history.

PowerShell PSReadLine history is commonly stored under:

`C:\Users\<user>\AppData\Roaming\Microsoft\Windows\PowerShell\PSReadLine\ConsoleHost_history.txt`

The investigation reviewed the history of multiple local user profiles rather than focusing on only one account.

This demonstrated that useful evidence may exist across multiple user contexts on the same endpoint.

PowerShell history can reveal commands related to:

- System discovery
- Network configuration
- Service manipulation
- Registry changes
- Remote access configuration
- Administrative activity

### Important Limitation

PSReadLine history should not be treated as a complete audit trail.

Commands may be missing, history may be deleted, and non-interactive PowerShell execution may not appear in this file.

For stronger visibility, PowerShell logging sources such as Script Block Logging should also be considered when available.

---

## Key Event IDs

| Source | Event ID | Purpose |
|---|---:|---|
| Windows Security | 4624 | Successful Logon |
| Windows Security | 4625 | Failed Logon |
| Windows Security | 4720 | User Account Created |
| Windows Security | 4732 | Member Added to Local Group |
| Sysmon | 1 | Process Create |
| Sysmon | 3 | Network Connection |
| Sysmon | 11 | File Create |
| Sysmon | 15 | FileCreateStreamHash |
| Sysmon | 22 | DNS Query |

---

## Key Takeaways

The most important lesson from this investigation was that individual events rarely tell the complete story.

A failed authentication event may be normal.

A successful RDP login may be legitimate.

A new local account may be administrative activity.

A network connection may belong to legitimate software.

The context emerges when these events are correlated.

A simplified investigation chain was:

`Authentication failures`

→ `Successful remote authentication`

→ `Session identification`

→ `Account creation`

→ `Privilege assignment`

→ `Process execution`

→ `File activity`

→ `Network communication`

→ `DNS activity`

→ `PowerShell artifacts`

The investigation reinforced the importance of using multiple telemetry sources and pivoting between identifiers such as Logon IDs, Process IDs, Process GUIDs, users, timestamps, files, and network indicators.

---

## Skills Practiced

- Windows Event Log analysis
- Windows authentication investigation
- RDP activity analysis
- Event correlation
- Logon ID correlation
- Account persistence detection
- Sysmon analysis
- Process tree analysis
- File activity investigation
- Download provenance analysis
- Network connection analysis
- DNS investigation
- PowerShell artifact analysis
- Attack timeline reconstruction

---

## Final Reflection

The key takeaway from this lab was not memorizing Event IDs.

The important skill was learning how to move from one piece of evidence to the next.

**Event IDs tell us what happened.  
Event fields tell us the context.  
Correlation tells us the story.**

This investigation demonstrated how authentication logs, account-management events, Sysmon telemetry, and PowerShell artifacts can be combined to reconstruct suspicious activity on a Windows endpoint.

---

> **Lab note:** This report documents the investigation methodology and lessons learned from a controlled training environment. Challenge answers, flags, credentials, and specific indicators have intentionally been omitted.

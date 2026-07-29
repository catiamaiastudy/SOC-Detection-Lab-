# PCAP Investigation Playbook

A practical workflow for investigating suspicious network traffic using Wireshark.

This playbook is designed to answer one question:

> **I received a PCAP from a suspected security incident. Where do I start?**

---

## 1. Understand the Investigation Goal

Before applying filters, define what you are trying to discover.

Examples:

- Was the server compromised?
- Which host initiated the suspicious activity?
- Was a malicious file uploaded?
- Were credentials compromised?
- Was code executed?
- Did the attacker move to other systems?
- Was data exfiltrated?

Convert the question into a hypothesis.

```text
Question
↓
Hypothesis
↓
Evidence needed
↓
Data source / protocol
↓
Filter
↓
Finding
↓
Next pivot
```

### Example

```text
Question:
Was a malicious file uploaded?

Hypothesis:
The attacker sent a file to the web server.

Evidence needed:
An HTTP request containing file data.

Where to look:
HTTP POST requests, request bodies, content types and filenames.

Finding:
Suspicious ZIP uploaded to an administrative endpoint.

Next pivot:
Filename → destination URI → subsequent requests involving the uploaded artifact.
```

---

## 2. Establish the Baseline

Do not immediately search for a specific attack.

First understand what is inside the capture.

### Questions to answer

- Which hosts are communicating?
- Which IP addresses generate the most traffic?
- Which protocols are present?
- Which servers and services can be identified?
- What time period does the capture cover?
- Are there obvious external IP addresses communicating with internal systems?

### Useful Wireshark views

```text
Statistics → Protocol Hierarchy
Statistics → Conversations
Statistics → Endpoints
```

These provide an initial map of the network activity before deeper investigation.

---

## 3. Identify Useful Pivots

A **pivot** is a known piece of information that can be used to discover related activity.

Examples:

```text
IP address
Hostname
Username
URI
Filename
Domain
Timestamp
User-Agent
Session / token
Suspicious parameter
```

### Pivot principle

```text
Finding
   ↓
Extract indicator
   ↓
Search for that indicator
   ↓
Discover related activity
   ↓
Extract new indicator
   ↓
Repeat
```

Do not restart the investigation after every finding.

**Pivot from what you already know.**

---

## 4. Investigate HTTP Traffic

Start broadly:

```wireshark
http
```

Requests only:

```wireshark
http.request
```

GET requests:

```wireshark
http.request.method == "GET"
```

POST requests:

```wireshark
http.request.method == "POST"
```

Traffic involving a specific IP:

```wireshark
ip.addr == x.x.x.x
```

Requests from a specific source:

```wireshark
ip.src == x.x.x.x && http.request
```

Search for a known URI or artifact:

```wireshark
http.request.uri contains "example"
```

### Remember

`GET` usually requests or retrieves a resource.

`POST` usually sends data to the server.

A POST request is **not automatically malicious**.

Always inspect:

```text
Method
URI
Headers
Content-Type
Request body
Source
Destination
Timestamp
Server response
```

---

## 5. Follow the Conversation

A packet rarely tells the whole story.

When suspicious traffic is identified:

```text
Right-click packet
→ Follow
→ TCP Stream
```

For HTTP traffic, use the relevant HTTP stream/conversation options when available.

This can reveal the complete interaction between client and server rather than individual packets.

Look for:

```text
Requests
Responses
Credentials
Commands
Tokens
JSON
Form data
Filenames
Errors
Application information
```

---

## 6. Investigate Suspicious POST Requests

When a POST request looks interesting, ask:

```text
Who sent it?
↓
Where was it sent?
↓
What data was submitted?
↓
What did the server return?
↓
What happened afterwards?
```

Inspect content types such as:

```text
application/x-www-form-urlencoded
application/json
multipart/form-data
```

Potentially interesting POST activity includes:

```text
Authentication
Account creation
Configuration changes
API operations
File uploads
Command submission
```

Do not assume what happened based only on the HTTP method.

---

## 7. Investigate File Uploads

Look for:

```text
POST requests
Upload-related URIs
multipart/form-data
filename=
Content-Disposition
Suspicious file extensions
```

Potential server-side executable files include:

```text
.jsp
.php
.aspx
```

Archives such as `.zip` may also contain executable or malicious content.

After identifying an uploaded artifact:

```text
Filename
↓
Upload destination
↓
Where was it stored/deployed?
↓
Search subsequent traffic for the artifact
↓
Was it accessed or executed?
```

**Upload does not prove execution.**

---

## 8. Investigate Possible Web Shells

Possible indicators include requests to server-side scripts containing parameters such as:

```text
cmd
command
exec
```

Example:

```text
POST /uploads/example.jsp

cmd=whoami
```

Ask:

```text
Was the file uploaded earlier?
Was the URI accessed afterwards?
Were operating-system commands supplied?
What did the server return?
Were additional commands sent?
```

Once a web shell is identified, it becomes a high-value pivot.

Search for **all subsequent requests to that URI**.

---

## 9. Build the Timeline

Record important activity while investigating.

Do not wait until the end.

```text
Timestamp | Source | Destination | Activity | Evidence
```

Example:

```text
08:01:12 | Attacker | Server | Suspicious HTTP request | URI...
08:02:34 | Attacker | Server | Account creation | POST...
08:03:10 | Attacker | Server | File upload | example.zip
08:03:57 | Attacker | Server | Command execution | cmd=ls
```

The timeline helps reveal the attack chain and identify missing evidence.

---

## 10. Distinguish Evidence from Inference

Always separate:

```text
What was observed
```

from:

```text
What we believe it means
```

Example:

**Observed**

```text
POST /shell.jsp
cmd=whoami
```

**Inference**

```text
The request appears to attempt operating-system command execution through a possible web shell.
```

To increase confidence, look for:

```text
Server response
Command output
Subsequent attacker activity
Endpoint logs
Other corroborating evidence
```

### Important

```text
Vulnerable ≠ Exploited

Upload ≠ Execution

Request ≠ Successful action

Attempted privilege escalation ≠ Successful privilege escalation
```

---

## 11. Investigation Loop

When stuck, return to this process:

```text
1. What am I trying to prove?

2. What evidence would prove it?

3. Where would that evidence exist?

4. What do I already know?

5. What can I use as a pivot?

6. What happened immediately before and after?

7. Can I confirm the action succeeded?
```

Do not ask:

> **Which Wireshark filter solves this question?**

Ask:

> **What evidence am I looking for, and where would I expect to find it?**

The filter comes afterwards.

---

## Quick Reference

| Goal | Starting Point |
|---|---|
| Understand the PCAP | Protocol Hierarchy / Conversations / Endpoints |
| Investigate web traffic | `http` |
| Find HTTP requests | `http.request` |
| Find POST activity | `http.request.method == "POST"` |
| Investigate one host | `ip.addr == x.x.x.x` |
| Investigate activity from one host | `ip.src == x.x.x.x` |
| Search a URI | `http.request.uri contains "..."` |
| Reconstruct a conversation | Follow TCP Stream |
| Investigate an upload | POST → Content-Type → filename → body |
| Investigate a web shell | URI → parameters → commands → response |
| Reconstruct attack sequence | Timeline + pivots |

---

## Investigation Notes Template

```text
Hypothesis:

Evidence needed:

Data source / protocol:

Filter / query:

Finding:

Confidence:

Next pivot:
```

---

> This playbook evolves with every investigation. New techniques, filters, protocols and lessons learned should be added as they are encountered.

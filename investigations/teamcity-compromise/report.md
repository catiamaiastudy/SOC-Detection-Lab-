# TeamCity Compromise Investigation

## Executive Summary

A network traffic investigation identified a compromise of a vulnerable JetBrains TeamCity server.

Analysis of the packet capture revealed that the attacker exploited an authentication bypass vulnerability affecting TeamCity 2023.11.3. Following the initial compromise, the attacker created a privileged user account, deployed a JSP web shell to establish persistent access, and used it to execute commands on the compromised server.

Further analysis showed credential-file manipulation and an unsuccessful attempt to escape the containerized environment and access the underlying host.

The investigation reconstructed the attack sequence from initial exploitation through post-exploitation activity using network traffic analysis in Wireshark and mapped relevant attacker behaviors to the MITRE ATT&CK framework.

## Investigation Scope

The investigation focused on network traffic captured during a suspected compromise of a JetBrains TeamCity server.

The packet capture (PCAP) was analyzed using Wireshark to identify suspicious network activity, determine the exploitation method, and reconstruct the attacker's actions following the initial compromise.

The analysis focused on:

- Identifying the affected TeamCity version and associated vulnerability
- Identifying the attacker and relevant network activity
- Analyzing HTTP requests associated with exploitation and post-exploitation
- Identifying persistence mechanisms and command execution
- Reconstructing the attack timeline
- Mapping relevant attacker behavior to MITRE ATT&CK

## Key Findings

- The compromised server was running JetBrains TeamCity 2023.11.3, a version affected by CVE-2024-27198, an authentication bypass vulnerability.
- Following exploitation, the attacker created a new user account and assigned it the SYSTEM_ADMIN role, obtaining administrative privileges on the TeamCity server.
- The attacker uploaded and deployed a malicious JSP web shell, enabling remote command execution on the compromised TeamCity server.
- Using the deployed web shell, the attacker modified `/tmp/Creds.txt`, writing new credentials (`a1l4m:youarecompromised`) to the file.
- The attacker attempted to escape the containerized environment and gain access to the underlying host by mounting the host filesystem inside a new container and using `chroot`. The observed attempt was unsuccessful.

## Attack Timeline

The following timeline was reconstructed from the network traffic observed in the packet capture.

| Sequence | Activity | Evidence |
|---|---|---|
| 1 | TeamCity exploitation | HTTP activity consistent with exploitation of CVE-2024-27198 against TeamCity 2023.11.3 |
| 2 | Administrative account creation | A new TeamCity user was created with the `SYSTEM_ADMIN` role |
| 3 | Authentication token activity | Requests were observed targeting the REST API token endpoint for the newly created account |
| 4 | Malicious plugin upload | `NSt8bHTg.zip` was uploaded through `/admin/pluginUpload.html` |
| 5 | Web shell deployment | The uploaded plugin contained `NSt8bHTg.jsp`, which accepted commands through the `cmd` parameter |
| 6 | First confirmed command execution | At `2024-06-30 08:03:57`, the attacker executed `ls` through the JSP web shell |
| 7 | Credential data manipulation | The attacker overwrote `/tmp/Creds.txt` with new credentials |
| 8 | Container escape attempt | The attacker attempted to access the underlying host using Docker volume mounting and `chroot` |

## Technical Analysis

### 1. TeamCity Version Identification

Analysis of the HTTP traffic identified the target application as JetBrains TeamCity.

The observed application information indicated that the affected server was running TeamCity version `2023.11.3`.

Identifying the exact software version was important because it allowed the investigation to determine whether the server was affected by known vulnerabilities and provided context for the suspicious HTTP activity observed later in the capture.

**Identified software:**

- Product: JetBrains TeamCity
- Version: `2023.11.3`

**Investigation method:**

When investigating an unknown web service, HTTP responses can reveal application and version information through headers, response bodies, banners, or application-specific content.

Once a version is identified, it can be correlated with vendor security advisories and known vulnerabilities.

### 2. Vulnerability Identification

After identifying the TeamCity version, known vulnerabilities affecting TeamCity `2023.11.3` were investigated.

The analysis identified `CVE-2024-27198`, an authentication bypass vulnerability affecting vulnerable TeamCity On-Premises installations.

The vulnerability can allow an unauthenticated attacker to bypass authentication and access authenticated endpoints, including functionality that may enable administrative actions.

Subsequent network activity observed in the PCAP, including the creation of a privileged TeamCity account, was consistent with post-exploitation activity associated with this vulnerability.

**Investigation method:**

When a potentially vulnerable service is identified:

1. Identify the product and exact version.
2. Search vendor security advisories and vulnerability databases for applicable CVEs.
3. Understand what the vulnerability enables an attacker to do.
4. Compare the expected exploitation behavior with the observed evidence.
5. Avoid confirming exploitation solely because the software version is vulnerable.
   

### 3. Privileged Account Creation

Following the suspected exploitation activity, the attacker submitted an HTTP POST request targeting the TeamCity REST users endpoint:

`/app/rest/users`

Analysis of the request payload revealed the creation of a new user account with the `SYSTEM_ADMIN` role.

Relevant fields observed in the request included:

```json
{
  "username": "c91oyemw",
  "password": "[REDACTED]",
  "roles": {
    "role": [{
      "roleId": "SYSTEM_ADMIN",
      "scope": "g"
    }]
  }
}
```

The `SYSTEM_ADMIN` role indicates that the newly created account was granted administrative privileges within TeamCity.

The subsequent HTTP response confirmed the presence of the newly created user, providing additional evidence that the account creation request succeeded.

**Investigation method:**

When investigating suspicious account creation through a web application or API:

1. Identify HTTP requests associated with user-management endpoints.
2. Inspect POST request bodies for account attributes such as usernames, roles, and permissions.
3. Determine the privilege level assigned to the new account.
4. Inspect the server response to determine whether the operation succeeded.
5. Correlate subsequent activity involving the newly created identity.
   
### 4. Web Shell Deployment

Following the creation of the privileged account, the attacker uploaded a malicious TeamCity plugin through the plugin upload functionality.

Network traffic showed an HTTP POST request to:

`/admin/pluginUpload.html`

Analysis of the request revealed the upload of the following archive:

`NSt8bHTg.zip`

Inspection of the uploaded content identified a JSP file within the plugin:

```text
buildServerResources/NSt8bHTg.jsp
```

The JSP code retrieved commands from an HTTP parameter named `cmd`:

```java
String query = request.getParameter("cmd");
```

Subsequent HTTP requests were observed targeting the deployed JSP:

```text
POST /plugins/NSt8bHTg/NSt8bHTg.jsp
```

These requests supplied operating-system commands through the `cmd` parameter, including the first observed command:

```text
cmd=ls
```

This activity confirmed that `NSt8bHTg.jsp` was being used as a web shell, providing the attacker with remote command execution on the compromised server.

**Investigation method:**

When investigating suspected web shell deployment:

1. Identify suspicious file or plugin uploads in HTTP traffic.
2. Inspect upload endpoints, filenames, content types, and request bodies.
3. Analyze uploaded content for server-side executable files such as `.jsp`, `.php`, `.aspx`, or similar technologies.
4. Look for parameters that may accept commands, such as `cmd`, `command`, or `exec`.
5. Search subsequent traffic for requests targeting the uploaded resource.
6. Correlate supplied parameters with operating-system commands.
7. Confirm execution using server responses or other observable effects whenever possible.

### 5. Command Execution

After deploying the JSP web shell, the attacker began issuing operating-system commands through HTTP POST requests to:

`/plugins/NSt8bHTg/NSt8bHTg.jsp`

The web shell accepted commands through the `cmd` parameter in URL-encoded form data.

The first observed command was:

```text
cmd=ls
```

The request was observed at:

`2024-06-30 08:03:57`

This provided evidence that the attacker was actively using the deployed web shell to execute commands on the compromised environment.

Additional requests to the same web shell contained further commands associated with post-exploitation activity, including file manipulation and an attempted container escape. These actions are analyzed in the following sections.

**Investigation method:**

Once a web shell has been identified:

1. Identify the URI used to access the web shell.
2. Filter subsequent traffic for requests targeting that URI.
3. Inspect request parameters and bodies for supplied commands.
4. Record timestamps to reconstruct the attack timeline.
5. Analyze each command to determine its purpose and potential impact.
6. Inspect corresponding responses where available to determine whether execution succeeded.
7. Use the web shell URI, attacker IP address, and related artifacts as pivots to identify additional activity.

### 6. Credential File Manipulation

During post-exploitation activity, the attacker used the web shell to modify a file containing credential data.

The following command was observed:

```bash
bash -c 'echo "username:al14m,password:youarecompromised" > /tmp/Creds.txt'
```

The command invokes Bash and uses `echo` to write a new username and password pair to:

`/tmp/Creds.txt`

The `>` redirection operator overwrites the destination file with the supplied content.

This activity demonstrates that the attacker was able to manipulate files on the compromised environment through commands executed via the deployed web shell.

**Investigation method:**

When analyzing commands associated with file manipulation:

1. Identify the command interpreter and executed command.
2. Identify filesystem paths referenced by the command.
3. Examine redirection operators such as `>`, `>>`, `<`, and pipes (`|`).
4. Determine whether the action reads, creates, overwrites, appends to, moves, or deletes data.
5. Record any credentials, filenames, paths, or other artifacts relevant to the investigation.
6. Correlate the command with subsequent activity to determine how the modified data was used.

### 7. Container Escape Attempt

During later post-exploitation activity, the attacker attempted to escape the containerized environment and gain access to the underlying host.

The following command was observed being submitted through the web shell:

```bash
docker run --rm -it -v /:/host ubuntu chroot /host
```

The command attempts to start a new Ubuntu container while mounting the root filesystem (`/`) of the Docker host inside the container at `/host`.

The `chroot /host` operation then attempts to change the apparent root directory of the process to the mounted host filesystem.

If successful, this technique could allow an attacker with sufficient Docker privileges to access and modify files on the underlying host rather than remaining restricted to the original containerized environment.

The available evidence indicates an attempted container escape; successful access to the underlying host was not confirmed.

**Investigation method:**

When investigating suspected container escape activity:

1. Identify commands interacting with container runtimes such as Docker.
2. Inspect volume mounts (`-v` or `--volume`) for access to sensitive host paths.
3. Look for mounts exposing the host root filesystem (`/`), Docker socket, or other privileged resources.
4. Identify commands such as `chroot` that may be used to operate within a mounted host filesystem.
5. Determine the privileges required for the command to succeed.
6. Correlate subsequent activity with host-level access to determine whether the escape was successful.
   
## Indicators of Compromise

The following indicators and artifacts were identified during the investigation:

| Type | Indicator | Context |
|---|---|---|
| IP Address | `23.158.56.196` | Source IP associated with the observed malicious HTTP activity |
| Username | `c91oyemw` | TeamCity account created with `SYSTEM_ADMIN` privileges |
| File | `NSt8bHTg.zip` | Malicious plugin archive uploaded to TeamCity |
| File | `NSt8bHTg.jsp` | JSP web shell deployed through the malicious plugin |
| URI | `/plugins/NSt8bHTg/NSt8bHTg.jsp` | Endpoint used to interact with the web shell |
| Parameter | `cmd` | HTTP parameter used to submit operating-system commands |
| File Path | `/tmp/Creds.txt` | Credential data file modified during post-exploitation |

## MITRE ATT&CK Mapping

The observed attacker behavior was mapped to the MITRE ATT&CK framework where sufficient evidence was available.

| Technique | ID | Observed Activity |
|---|---|---|
| Stored Data Manipulation | `T1565.001` | The attacker overwrote credential data stored in `/tmp/Creds.txt` using a command executed through the web shell |

Additional ATT&CK mappings may apply to other observed behaviors, including web shell usage and container-related activity. These mappings were not included without further validation.

> MITRE ATT&CK mappings should describe observed attacker behavior rather than being assigned solely based on tools, filenames, or assumptions.

## Conclusion


The investigation identified a sequence of malicious activity targeting a vulnerable JetBrains TeamCity server.

Network traffic analysis revealed activity consistent with exploitation of an authentication bypass vulnerability affecting TeamCity 2023.11.3. Following the initial compromise, the attacker created a privileged TeamCity account with the `SYSTEM_ADMIN` role and uploaded a malicious plugin containing a JSP web shell.

The web shell was subsequently used to execute operating-system commands, manipulate credential data stored on the compromised environment, and attempt to access the underlying host from the containerized environment.

Although the attacker demonstrated significant control over the compromised TeamCity environment, the available evidence did not confirm that the attempted container escape successfully resulted in host-level access.

The investigation demonstrates how network traffic analysis can be used to reconstruct an attack chain by correlating HTTP requests, application behavior, uploaded artifacts, command execution, and timestamps.

## Lessons Learned

This investigation reinforced several principles that can be applied to future security investigations:

- Start with the question being investigated and translate it into a hypothesis before choosing filters or tools.
- Use known indicators as pivots to reduce the investigation scope and reconstruct related activity.
- Build timelines to understand the sequence of attacker actions rather than analyzing events in isolation.
- Treat HTTP requests as evidence of attempted actions and correlate them with server responses or subsequent behavior whenever possible.
- When a suspicious artifact such as a web shell is identified, pivot on its URI, source IP, parameters, and timestamps to discover additional activity.
- Distinguish observed evidence from analyst inference and avoid claiming successful exploitation or privilege escalation without supporting evidence.
- Record useful filters, commands, indicators, timestamps, and investigation decisions during analysis rather than reconstructing them afterwards.
- Map behavior to MITRE ATT&CK only when the observed activity supports the technique.

## Disclaimer

This investigation was conducted in a controlled training environment for educational and defensive security purposes. Indicators and credentials shown in this report originate from the lab environment and do not represent production systems.

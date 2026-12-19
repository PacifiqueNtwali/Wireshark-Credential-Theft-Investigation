# Credential theft investigation with Wireshark

**Finding · Confirmed credential exfiltration in a training capture**

I traced an outbound email from `DESKTOP-WIN11PC` containing eight login records. About 31 seconds after the first suspicious DNS lookup, an external mail server accepted the message. The strongest evidence was the combination of the readable email body and the server’s final `250 OK` response.

**Scope** | [Unit 42 January 2023 Wireshark exercise](https://unit42.paloaltonetworks.com/january-wireshark-quiz/) · Wireshark · VirusTotal · Offline PCAP analysis

Unit 42 populated the workstation with simulated login data. I treated the exercise as a high-priority incident because the message exposed credentials across multiple services.

## Timeline

All times are UTC on January 5, 2023.

| Time | Evidence | Interpretation |
|---|---|---|
| 22:51:00.220 | DNS query for `savory[.]com[.]bd` | Earliest suspicious lookup I identified |
| 22:51:00.319 | HTTP GET for `/sav/Ztvfo.png` from `45.56.99[.]101` | Possible payload delivery. The filename alone cannot establish file type or execution. |
| 22:51:30 | SMTP authentication to `204.11.58[.]28` returned `235` | Server accepted the login |
| 22:51:31 | Server returned `250 OK` after the message body | Server accepted the message. Final inbox delivery remains unverified. |
| 22:53:09 | SMTP QUIT and server reply `221` | Session closed |

## How I traced the activity

### 1. Identify the workstation

I set Wireshark to UTC and checked the ARP reply linking `192.168.1.27` to `bc:ea:fa:22:74:fb`. The same IP appeared in all 14 IPv4 conversations. The SMTP greeting and message body later identified the host as `DESKTOP-WIN11PC` and the Windows user as `windows11user`.

![ARP reply, DNS lookup and HTTP request in UTC](screenshots/01-initial-network-activity.png)

Under **Statistics → Conversations**, the largest exchange showed about 691 kB received from the HTTP server and 7 kB sent. That direction suggested a download. To find evidence of data leaving the host, I examined the smaller outbound conversations.

[IPv4 conversations](screenshots/02-ipv4-conversations.png) · [Ethernet conversations](screenshots/03-victim-mac-address.png)

### 2. Verify what left the network

I applied the `smtp` display filter and used **Follow → TCP Stream**. The server advertised STARTTLS, but the captured session proceeded to AUTH LOGIN with readable message content. The client submitted the message to `bh-41.webhostbox[.]net` using the envelope sender `marketing@transgear[.]in` and recipient `zaritkt@arhitektondizajn[.]com`.

The first `250 Accepted` acknowledged the recipient. I checked for a second success response **after DATA** to confirm that the server also accepted the message itself.

![Redacted SMTP stream showing authentication, recipient, message body and final acceptance](screenshots/05-smtp-tcp-stream-redacted.png)

[SMTP greeting and headers](screenshots/04-smtp-traffic-analysis.png) · [Packet list and response codes](screenshots/09-smtp-authentication.png)

### 3. Assess exposure

The message listed Windows 11 Pro, an Intel Core i5-13600K and approximately 32 GB of RAM. It also contained eight credential entries associated with Thunderbird and Microsoft Edge.

- Three email entries covered IMAP, SMTP and webmail.
- Five website entries covered Coca-Cola, LinkedIn, Amazon, Target and The New York Times.

Several entries shared a username. The capture establishes exposure of eight records. It does not establish eight unique accounts or successful use of the stolen credentials.

[Redacted credential records](screenshots/08-stolen-account-credentials-redacted.png)

### 4. Check the recipient domain

In my [VirusTotal lookup](screenshots/06-recipient-domain-reputation.png), 12 of 92 vendors flagged `arhitektondizajn[.]com` as malicious. That result reflects the lookup date. The packet evidence supports the exfiltration finding independently of domain reputation. The recipient address alone cannot identify who controlled the mailbox.

## MITRE ATT&CK assessment

| Technique | Supporting evidence |
|---|---|
| [T1048.003 · Exfiltration Over Unencrypted Non-C2 Protocol](https://attack.mitre.org/techniques/T1048/003/) | Readable credentials sent over SMTP to an external mail server |
| [T1082 · System Information Discovery](https://attack.mitre.org/techniques/T1082/) | System details appeared in the message. The collection method is unknown. |
| [T1555.003 · Credentials from Web Browsers](https://attack.mitre.org/techniques/T1555/003/) | Edge-labeled login records suggest browser credential collection. Endpoint evidence would be needed to verify how they were acquired. |

## Recommended response

These actions are recommendations for a live incident. I analyzed an offline capture and performed no endpoint remediation.

1. **Contain and preserve evidence.** Escalate to incident response, isolate the workstation under the response playbook and preserve relevant endpoint, DNS and email logs.
2. **Protect accounts.** Revoke active sessions, reset exposed credentials from a trusted device and check sign-in logs and mail forwarding rules for misuse.
3. **Determine scope.** Search other hosts for the same HTTP path, recipient and direct outbound SMTP activity. Review endpoint process and file events around 22:51 UTC to test whether the download led to execution.
4. **Eradicate and recover.** Remove confirmed persistence or rebuild from a trusted image if integrity is uncertain. Validate endpoint health and monitor for renewed outbound traffic before closing the incident.

**Detection improvement** · Alert when a workstation outside the approved mail infrastructure makes a direct external SMTP connection shortly after an unusual HTTP download. Check the initiating process and approved exceptions before escalating.


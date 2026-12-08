# Kelvara — Compromise Investigation Report

## 01 Executive summary and scope

Project 11 | The Phantom Menace | Jedha Windows Security | 8 December 2026

Assessment: high-priority suspected endpoint compromise in a simulated environment. Historical security records show suspicious activity associated with the jarjar account, Windows Installer execution and creation of ProcDump by a LOCAL SYSTEM subject. The scenario suggests privilege escalation and attempted credential access, but neither the exact escalation mechanism nor credential extraction is independently proven.

### Scope and methodology

Authorized, read-only review of the supplied archived Windows Security EVTX, local account membership and file metadata. PowerShell was used to parse event records and correlate timestamps, process identifiers and security identities. No exploitation, artifact execution, dump inspection or remediation was performed.

### Key metrics

| Metric | Result |
| --- | --- |
| Archived security events | 470 |
| Process creation records (4688) | 102 |
| Successful logons (4624) | 13 |
| Critical or Warning records | 0 |
| Security log clearing records (1102) | 1 |
| Enabled local accounts / enabled administrators | 4 / 1 |
| Suspicious artifacts | 2 |
| Initial vs final EVTX SHA-256 | Match |

### Business impact (hypothetical)

If replicated in a production cryptocurrency-related organization, SYSTEM access could threaten endpoint integrity, credentials and access to sensitive business systems. No wallet access, asset loss, lateral movement or exfiltration was demonstrated.

## 02 System and forensic evidence

### Local account audit

Investigation host: Windows 10 Pro, build 19045, 64-bit. The four enabled local Users group accounts are hansolo, jarjar, jedhadmin and lukesky. Of these, only jedhadmin is a direct member of Administrators. The built-in Administrator account is disabled. Historical logs contain machine names different from the current lab host; the exported log is treated as historical evidence.

### Evidence register

| Item | Observed metadata |
| --- | --- |
| EVTX archive | jarjar-hacking-seclogs.evtx; 1,118,208 bytes |
| Archive timestamps | 26 June 2025, 16:12:32 creation; 16:12:33 modification |
| edge.msi | 0 bytes; Hidden, Archive; 28 Oct 2025 09:36:19 |
| lsass.dmp | 4,096 bytes; Hidden, System, Archive; 28 Oct 2025 09:39:14 |

Both artifacts were located directly in the jarjar profile. The Force option exposed hidden files; recursive traversal was not necessary. File dates are later than the May incident. The empty MSI and small dump are consistent with training placeholders, not proof of executable payload contents or a complete memory acquisition.

### Integrity verification

Initial and final SHA-256 values displayed in PowerShell match:
656B9B7EA2268EF182700A444A3BBDD924B5EBD5259749FEED3A7AC9E4D99A1A

Matching hashes support unchanged archive bytes between the two observations, not authenticity or completeness before collection. No raw evidence is included in this report.

## 03 Security log analysis and timeline

Event distribution: 4703 (110), 4673 (109), 4689 (107), 4688 (102), 4624 (13), 4672 (9), 4634 (5), 4799 (4), 4648 (3), 6416 (2), 4798 (2), 4625 (2), 1102 (1), 4674 (1). All records displayed Information, including 469 with numerical level 0 and one with level 4. Absence of warnings is not evidence of safety.

Successful logons: SYSTEM (7 service), jarjar (one network and one unlock), jedhadmin (four interactive). These records do not establish how the attacker originally obtained access.

| 26 May 2025 (lab time) | Observed event / interpretation |
| --- | --- |
| 22:07:49 | 1102: audit log cleared by jedhadmin (record 37430) |
| 22:08:25 / 22:08:28 | jarjar network logon / workstation unlock |
| 22:08:37 | PowerShell created under jarjar |
| 22:08:47 | whoami.exe created; identity discovery consistent |
| 22:09:14 / 22:10:16 | reg.exe created; exact operations unknown |
| 22:10:38 | Installer activity and SYSTEM service logon |
| 22:10:49 | Additional whoami.exe creation |
| 22:11:08 | Installer and machine-account command shell activity |
| 22:11:50 | ProcDump creation; SYSTEM creator SID confirmed |

Timestamps are displayed local lab times; time zone and clock synchronization were not verified. Equal-second events cannot establish ordering without record-level correlation. The earlier log clearing is not attributed to jarjar.

## 04 Process correlation and findings

### Process relationships

The archived records show explorer.exe (0x280) as parent of powershell.exe (0x1b88). Selected children share parent PID 0x1b88: conhost.exe (0x32e4), whoami.exe (0x91c), reg.exe (0x30e8) and msiexec.exe (0x27a8). These are selected relationships, not the entire process tree.

A separate cmd.exe instance (0xc88) is the recorded parent of procdump.exe (0x2d9c). Event 4688 record 37683 identifies the creator SID as S-1-5-18 and logon ID 0x3e7. The target SID is S-1-0-0, so a separate target token was not established. The complete causal chain between the installer and the later shell is not proven.

### Risk register

| ID / priority | Finding and confidence |
| --- | --- |
| KEL-01 / High | Suspicious shell and discovery activity: process creation observed; malicious intent inferred from scenario. |
| KEL-02 / High | Suspected Installer policy abuse: temporal correlation; historical policy values and package contents unverified. |
| KEL-03 / High | SYSTEM ProcDump creation: creator SID confirmed; LSASS targeting and credential extraction not independently verified. |
| KEL-04 / Medium | Hidden artifacts: metadata confirmed; payload and dump contents unverified. |
| KEL-05 / Medium | Audit log clearing: confirmed administrator event before suspicious activity; motive unknown. |

Priorities reflect potential production impact, not measured exploitability or a CVSS score. The supplied JULIE solution and validated summary describe the intended scenario; they are not independent forensic evidence.

## 05 MITRE ATT&CK mapping

Mappings classify observed or suspected behavior; they do not prove adversary intent. Technique labels are based on MITRE ATT&CK Enterprise.

| Technique | Evidence and confidence |
| --- | --- |
| T1059.001 – PowerShell | Observed process creation; suspicious context. |
| T1033 – System Owner/User Discovery | whoami.exe observed; purpose consistent with identity discovery. |
| T1012 – Query Registry | Candidate only: reg.exe observed, query operation not verified. |
| T1218.007 – Msiexec | Candidate only: installer execution observed; malicious proxy execution not proven. |
| T1059.003 – Windows Command Shell | cmd.exe creation observed; associated with later ProcDump creation. |
| T1003.001 – LSASS Memory | Suspected credential access based on scenario and artifact name; no dump contents or target command verified. |

Log clearing is recorded as a contextual observation, not an attributed adversary technique. Initial access, persistence, command and control, lateral movement and exfiltration remain unestablished.

### Reference material

MITRE ATT&CK Enterprise techniques: https://attack.mitre.org/techniques/ (individual technique IDs above).

Microsoft Learn, AlwaysInstallElevated: https://learn.microsoft.com/en-us/windows/win32/msi/alwaysinstallelevated. Microsoft identifies the policy as a significant security risk. Disable it in both computer and user policy scopes.

## 06 Response and remediation plan

The following actions are recommendations for a real incident response team, not changes executed in the Jedha environment.

| Priority / owner | Action and verification |
| --- | --- |
| P0 / Incident response | Isolate endpoint; preserve logs, disk and volatile evidence through approved forensic procedures. Record custody, hashes, timestamps and access restrictions. |
| P0 / Identity team | Assess potentially exposed accounts; revoke affected sessions and rotate credentials from a trusted device after containment. Verify new credentials and review sign-in logs. |
| P1 / Endpoint engineering | Disable AlwaysInstallElevated in both user and computer policies; verify effective settings across the fleet. Restrict software installation to managed channels. |
| P1 / Endpoint engineering | Deploy application control, least privilege and supported LSASS protections; validate compatibility and effective configuration. |
| P1 / SOC | Centralize logs; monitor 4688, 4624, 4672 and 1102; correlate unusual installer and shell activity with endpoint telemetry. Validate alerts using approved benign simulations. |
| P2 / Recovery team | Rebuild affected endpoint from trusted media if compromise is confirmed; patch, verify controls and monitor before reconnecting. |

### Closure criteria

Document incident scope, validate policy remediation, confirm credential response, verify logging and endpoint monitoring, and obtain incident-owner approval before restoration. No production recovery has been performed.

## 07 Limitations and evidence index

### Limitations

The investigation relies on screenshots of an educational environment and the supplied solution. The original EVTX was not independently parsed by the report author. No historical registry policy values, process command lines, MSI contents, LSASS access telemetry or dump contents were verified. The exact initial access method, escalation mechanism and credential compromise remain unresolved.

### Evidence index (local screenshot names)

| Reference | Evidence |
| --- | --- |
| 02 | System baseline and local users audit |
| 03 | EVTX metadata and initial SHA-256 |
| 04 | Security event statistics |
| 05 | Successful logon investigation |
| 06a–06c | Initial process enumeration, jarjar activity and PowerShell details |
| 07 | Installer and ProcDump timeline |
| 08 | ProcDump SYSTEM creator identity |
| 09a–09b | Artifact metadata and hidden attributes |
| 10 | JULIE attack summary validation |
| 11 | Security log clearing investigation |
| 12 | Final SHA-256 verification |

Screenshot references are an index to the learner’s local evidence, not embedded attachments. Public copies should mask host identifiers, account-specific SIDs and network addresses; never publish raw logs, installer packages or memory dumps.

### Conclusion

The defensive investigation reconstructed a plausible attack sequence and confirmed SYSTEM-context process creation while preserving the archived evidence. JULIE accepted the attack summary. The report is suitable as a portfolio case study, subject to evidence redaction review and any instructor-specific submission requirements.

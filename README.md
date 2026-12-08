# Windows Threat Hunting & Incident Analysis

Portfolio project 11 | December 2026 | Jedha — The Phantom Menace | Kelvara

Read-only investigation of an archived Windows Security event log and simulated compromise artifacts. Focus: authentication, process correlation, privilege escalation indicators, SYSTEM identity and incident response.

![Investigation workflow](docs/architecture.svg)

## Results

| Metric | Result |
|---|---:|
| Security events | 470 |
| Process creation records | 102 |
| Successful logons | 13 |
| Critical or Warning events | 0 |
| Hidden artifacts | 2 |
| Security log clearing events | 1 |
| Initial/final EVTX SHA-256 | Match |
| Evidence screenshots | 14 |

## Deliverables

- [Full compromise report (Markdown)](reports/Kelvara-Compromise-Report.md)
- [Professional report (PDF)](reports/Kelvara-Compromise-Report.pdf)
- [Editable report (Word)](reports/Kelvara-Compromise-Report.docx)
- [Evidence inventory](docs/evidence-inventory.md)
- [Read-only EVTX audit script](scripts/read-only-evtx-audit.ps1)

## Key findings

The archived records show suspicious PowerShell activity, registry utility execution, Windows Installer activity and ProcDump creation by a LOCAL SYSTEM subject. The scenario suggests AlwaysInstallElevated abuse and attempted credential access; neither the precise mechanism nor actual credential extraction was independently demonstrated. The log clearing event predates suspicious activity and is not attributed to the attacker.

## Scope and ethics

Authorized educational lab. No exploit execution, credential extraction or remediation performed. The two artifacts appear consistent with training placeholders. Raw EVTX, MSI and memory dumps are excluded. Screenshots are selected and redacted; review before publishing. The script is reconstructed from manual investigation and has not been independently executed end-to-end. The report relies on screenshots, not independent parsing of the original archive by the author.

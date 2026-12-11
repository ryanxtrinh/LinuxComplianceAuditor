# Linux Security Compliance Audit Report

**System:** Ubuntu Linux running under Windows Subsystem for Linux (WSL)
**Tool:** LinuxComplianceAuditor (63 controls based on CIS Benchmarks)
**Frameworks:** NIST CSF 2.0 and ISO/IEC 27001:2022 Annex A
**Follow-up audit date:** 2026-12-10

## 1. Executive summary

The host currently scores **80% (Satisfactory)**, with **9 of 50 applicable controls failing**. One of them is High risk: the host firewall is not active.

The baseline audit scored 66% (Needs Improvement) with 17 failures. Remediation fixed 9 controls and raised the score to 83% (Satisfactory). In the follow-up audit, one fixed control, package patching (SVC-07), had failed again because new updates had been released. This is configuration drift.

| Audit | Score | Rating | Failed controls |
|---|---|---|---|
| Baseline | 66% | Needs Improvement | 17 |
| After remediation | 83% | Satisfactory | 8 |
| Follow-up (2026-12-10) | 80% | Satisfactory | 9 |

**Priority action:** enable the host firewall (NET-01). Then patch the system and enable failed-login lockout and auditd.

## 2. Scope and methodology

- **Control areas:** SSH server, password policy, accounts and privileges, file permissions, network and kernel, services and software, logging and monitoring, filesystem.
- **Read-only:** the tool gathers evidence and changes nothing, which keeps the auditor independent of remediation.
- **Not applicable (13):** the 12 SSH controls (no SSH server is installed) and the bootloader check (FP-06), which does not apply under WSL.
- **Scoring:** High = 3, Medium = 2, Low = 1 points. PASS earns full points, PARTIAL half, FAIL zero. Score = earned ÷ possible.

## 3. Summary of findings

| ID | Finding | Risk | NIST CSF 2.0 | ISO 27001:2022 |
|---|---|---|---|---|
| NET-01 | Host firewall is not active | High | PR.IR-01 | A.8.20 Networks security |
| PWD-04 | Minimum password length not enforced | Medium | PR.AA-01 | A.5.17 Authentication information |
| PWD-06 | No account lockout after failed logins | Medium | PR.AA-03 | A.8.5 Secure authentication |
| SVC-07 | Installed packages not up to date | Medium | PR.PS-02 | A.8.8 Technical vulnerabilities |
| SVC-08 | Mandatory access control not enabled | Medium | PR.PS-05 | A.8.7 Protection against malware |
| LOG-01 | auditd not installed or running | Medium | PR.PS-04 | A.8.15 Logging |
| FS-02 | /tmp allows executables and device files | Medium | PR.PS-05 | A.8.19 Software installation |
| ACC-04 | Default umask not restrictive | Low | PR.AA-05 | A.8.3 Information access restriction |
| FP-05 | /etc/crontab permissions too loose | Low | PR.PS-01 | A.8.9 Configuration management |

## 4. Detailed findings

### NET-01: Host firewall is not active (High)

- **Condition:** No active host firewall (ufw, firewalld, or nftables/iptables rules) was found filtering incoming traffic.
- **Criteria:** A host firewall filters incoming traffic with a default-deny policy.
- **Risk:** Every listening service is exposed to the network, including services the owner doesn't know are running.
- **Recommendation:** `sudo ufw default deny incoming && sudo ufw enable`, allowing only needed services. If ufw cannot run under WSL, document Windows Defender Firewall as a compensating control.

### PWD-04: Minimum password length not enforced (Medium)

- **Condition:** pam_pwquality is not enabled, or its `minlen` is below 14.
- **Criteria:** pam_pwquality enabled with `minlen` of 14 or more.
- **Risk:** Short passwords can be cracked quickly. Length is the biggest factor in password strength.
- **Recommendation:** Install `libpam-pwquality` and set `minlen = 14` in `/etc/security/pwquality.conf`.

### PWD-06: No account lockout after failed logins (Medium)

- **Condition:** No pam_faillock or pam_tally2 entry in the PAM authentication stack.
- **Criteria:** Accounts lock after repeated failed logins.
- **Risk:** An attacker can guess passwords against local logins indefinitely.
- **Recommendation:** Add pam_faillock to `/etc/pam.d/common-auth` and set `deny = 5` in `/etc/security/faillock.conf`.

### SVC-07: Installed packages not up to date (Medium)

- **Condition:** Pending upgrades were found, including at least one from the security repositories. This control passed after remediation and has since regressed.
- **Criteria:** No pending upgrades as of the last `apt update`.
- **Risk:** Each pending security update is a known, published vulnerability.
- **Recommendation:** `sudo apt update && sudo apt upgrade`. Confirm automatic security updates (SVC-06, passing) are applying, and re-audit on a schedule to catch drift.

### SVC-08: Mandatory access control not enabled (Medium)

- **Condition:** Neither AppArmor nor SELinux is active.
- **Criteria:** AppArmor enabled, or SELinux in enforcing mode.
- **Risk:** A compromised program can reach anything its user account can.
- **Recommendation:** `sudo apt install apparmor apparmor-utils && sudo systemctl enable --now apparmor`. If the WSL kernel does not support AppArmor, record an accepted exception.

### LOG-01: auditd not installed or running (Medium)

- **Condition:** The Linux audit daemon is not running.
- **Criteria:** auditd is installed and active.
- **Risk:** Logins, privilege use and changes to key files are not recorded, leaving an investigation little to work with.
- **Recommendation:** `sudo apt install auditd && sudo systemctl enable --now auditd`, or record a WSL exception.

### FS-02: /tmp allows executables and device files (Medium)

- **Condition:** `/tmp` is not mounted with all of `nodev`, `nosuid` and `noexec`.
- **Criteria:** `/tmp` mounted `nodev,nosuid,noexec`.
- **Risk:** Every user can write to `/tmp`, so attackers often download and run tools there.
- **Recommendation:** Add `nodev,nosuid,noexec` to `/tmp` in `/etc/fstab`, then `sudo mount -o remount /tmp`.

### ACC-04: Default umask not restrictive (Low)

- **Condition:** `/etc/login.defs` does not set `UMASK` 027 or stricter.
- **Criteria:** `UMASK 027` or stricter.
- **Risk:** New files each user creates are readable by every other user.
- **Recommendation:** Set `UMASK 027` in `/etc/login.defs`.

### FP-05: /etc/crontab permissions too loose (Low)

- **Condition:** `/etc/crontab` is not mode 0600, root:root.
- **Criteria:** Mode 0600 or stricter, owned by root:root.
- **Risk:** A readable crontab shows which scripts run as root and when, a roadmap for privilege escalation.
- **Recommendation:** `sudo chown root:root /etc/crontab && sudo chmod 600 /etc/crontab`.

## 5. Remediated controls

Nine baseline failures were fixed, raising the score from 66% to 83%.

| ID | Control | Risk | Status on 2026-12-10 |
|---|---|---|---|
| PWD-01 | Passwords have a maximum age | Medium | Passing |
| PWD-02 | Minimum days between password changes | Low | Passing |
| ACC-05 | Inactive accounts disabled automatically | Low | Passing |
| ACC-08 | sudo usage logged to a dedicated file | Low | Passing |
| NET-03 | ICMP redirects not sent | Medium | Passing |
| NET-04 | ICMP redirects not accepted | Medium | Passing |
| NET-09 | Suspicious packets logged | Low | Passing |
| FS-03 | /dev/shm blocks executables and device files | Medium | Passing |
| SVC-07 | Installed packages up to date | Medium | Regressed |

The SVC-07 regression shows that compliance holds only at a point in time. Controls that depend on outside change, such as patch levels, need continuous monitoring or scheduled re-audits.

## 6. Limitations

- **Point in time:** results reflect the system on the audit date only.
- **Environment:** WSL shares the Windows kernel and network stack, so the firewall, AppArmor and auditd controls may not be fully supported. Any that can't be fixed should be documented as accepted exceptions with compensating controls.
- **Coverage:** 63 controls are a subset of the full CIS Benchmark. Policies, people and applications were not reviewed.
- **Certification:** controls are based on CIS Benchmark recommendations; this is not an official CIS-certified assessment.

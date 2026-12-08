# Security Policy

## Scope

Linux Security Compliance Auditor is a read-only tool. It never changes the system it audits, but it does read sensitive files (such as /etc/shadow) when run with sudo, and it writes reports that may contain evidence about the system's configuration.

## Supported versions

Only the latest commit on `main` is supported.

## Reporting a vulnerability

Please do not open a public issue for security problems. Use GitHub's private reporting instead: go to the **Security** tab of this repository and choose **Report a vulnerability**.

Useful details to include:

- what the issue is and where it is in the code
- steps to reproduce it
- the possible impact (for example, the tool writing outside its output folder or leaking sensitive file contents into a report)

I will acknowledge reports as soon as I can and credit you in the fix unless you prefer otherwise.

## Handling reports from this tool

The HTML and CSV reports can reveal weaknesses in the audited system. Treat them as confidential and don't commit real audit output to public repositories.

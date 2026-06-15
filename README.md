# emailsec

A minimal CLI tool for checking SPF and DMARC record presence on domains — built for penetration testers and security auditors who need quick, screenshot-friendly output.

## Why this exists

During external assessments and bug bounty recon, you often need to verify whether a target domain has email authentication records configured. Existing tools either dump raw DNS output or produce verbose reports. **emailsec** gives you exactly what you need:

- **SPF present?** Yes or no.
- **DMARC present?** Yes or no.
- For subdomains, it also checks the **organizational domain** — because a missing SPF on `drive.google.com` doesn't mean the domain is insecure.
- A **Notes** section reminding you to cross-verify whether the domain actually sends email.

No color codes, no policy scoring, no 80-column tables. Just presence checks and practical notes.

## Features

- Checks SPF and DMARC presence for any domain or subdomain
- Automatically checks the organizational domain when auditing a subdomain
- Notes DMARC inheritance when a subdomain's DMARC comes from the parent
- Falls back to Google DNS (`8.8.8.8`) if the system resolver times out
- Saves output to `<domain>_dmarc-spf-check.txt` for evidence collection
- Plain text output, no color — ready for screenshots and reports

## Installation

```bash
python3 -m pip install -e .
```

Requires Python 3.9+ and [dnspython](https://pypi.org/project/dnspython/).

## Usage

```bash
python3 -m emailsec <domain>
```

### Apex domain

```bash
$ python3 -m emailsec example.com
Domain: example.com

SPF (example.com): Present
DMARC (example.com): Present

Notes:
- Cross verify whether this domain is actually used to send email.
- If SPF or DMARC is missing, validate whether spoofing/abuse is practical for this domain.

Saved to: example.com_dmarc-spf-check.txt
```

### Subdomain

```bash
$ python3 -m emailsec drive.google.com
Domain: drive.google.com

SPF (drive.google.com): Not Present
DMARC (drive.google.com): Present (via _dmarc.google.com)
SPF (organizational domain google.com): Present
DMARC (organizational domain google.com): Present (via _dmarc.google.com)

Notes:
- Cross verify whether this domain is actually used to send email.
- Subdomain SPF/DMARC absence is not always a finding; confirm the subdomain sends mail.
- DMARC may be inherited from the organizational domain if no _dmarc.<subdomain> record exists.
- If SPF or DMARC is missing, validate whether spoofing/abuse is practical for this domain.

Saved to: drive.google.com_dmarc-spf-check.txt
```

### Custom DNS resolver

If the system resolver times out (common on some networks), the tool automatically retries with `8.8.8.8`. You can also specify a resolver manually:

```bash
python3 -m emailsec example.com -n 1.1.1.1
```

## Running tests

```bash
python3 -m pytest tests/ -v
```

## Notes for auditors

- **SPF is not inherited.** A subdomain like `drive.google.com` does not inherit `google.com`'s SPF. If the subdomain doesn't send email, missing SPF is not a vulnerability.
- **DMARC is inherited.** A DMARC record on the organizational domain protects subdomains by default. The tool shows `(via _dmarc.<parent>)` when this inheritance is detected.
- **Missing SPF on a subdomain** is not automatically a finding. The tool notes this so you can verify whether the subdomain actually sends email before reporting it.
- Use this tool as a **quick check** during recon, not as a complete email security assessment. For detailed policy analysis, use tools like [MXToolbox](https://mxtoolbox.com/) or [dmarcadvisor](https://dmarcadvisor.com/).

## License

[MIT](LICENSE)
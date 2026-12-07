# Security policy

## Report a problem in the toolkit privately

If you find a security problem in the toolkit itself, report it privately. Examples: a script that can change a system although it should only read, a script that can leak credentials or results, a runner that runs more than the query it was given, or a check in `tools/` that can be bypassed.

- If the Security tab offers **private vulnerability reporting**, use "Report a vulnerability".
- If that option is unavailable, or you prefer to contact us directly, use the contact page on [www.spirhed.com](https://www.spirhed.com/) and ask for the maintainers of the Cyber Resilience Toolkit.

Do not open a public issue or pull request for a security problem.

## What to include

- The file and, if you can, the line.
- What happens, and what should happen instead.
- How to reproduce it, with example values only: `example.com`, `example.no` and the documentation address ranges 192.0.2.0/24, 198.51.100.0/24 and 203.0.113.0/24.

Never include results, host names, account names, IP addresses, tenant IDs or other data from a real environment, in a report, an issue or a pull request.

## What happens next

The maintainers confirm that they have received the report, assess it, and agree with you when and how the problem and the fix are made public. A fixed version gets an entry in [CHANGELOG.md](CHANGELOG.md).

## What is out of scope

- **Weaknesses that the toolkit finds in your own environment.** Those are yours to handle. The toolkit exists to find them.
- **Vulnerabilities in Microsoft products.** Report them to the Microsoft Security Response Center (MSRC).
- **Wrong or missing results** that are not a security problem. Open a normal issue, with example values only.

## Supported versions

Fixes are made to the latest version on the default branch. Use the latest version.

## Handling of results

The results of the toolkit list weaknesses, host names, accounts and expiry dates. Treat them as confidential:

- Store them where access is controlled and logged, and delete them when they are no longer needed.
- Share them with named people through a link, not as an email attachment.
- Never commit them to a repository. The `out/` folder is excluded in `.gitignore` for that reason.

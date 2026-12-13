# Provider announcements

Every announcement from AWS, Cloudflare and GitHub that could give omnifob a new feature or change how it works, with what was done about each:

- [AWS](aws.md): What's New posts about IAM, IAM Identity Center, STS, AWS Sign-In, console sign-in and credential providers, back to 2009.
- [Cloudflare](cloudflare.md): changelog posts about API tokens, OAuth, Cloudflare CLI, Organizations, accounts and sign-in, back to the start of the changelog feed in February 2024.
- [GitHub](github.md): changelog posts about tokens, OAuth and GitHub Apps, Git Credential Manager, `gh auth`, SSO, 2FA, passkeys and SSH keys, back to 2018.

## How they stay current

Raw announcements from each upstream provider are archived daily as plain JSONL in [garysassano/news-archive](https://github.com/garysassano/news-archive).
The [news workflow](../../.github/workflows/news.yml) calls the archive's shared [inbox workflow](https://github.com/garysassano/news-archive/tree/main/inbox), which filters the archive through the declarative rules in [filters.yaml](filters.yaml), validates the tables, and adds new matches at the top of each table as 🆕.

Because the filter scans the full archive on every run, widening a rule in `filters.yaml` automatically backfills matching historical posts on the next run without hitting upstream endpoints again.
Existing rows keep their title, status and notes; an empty Blog cell is filled automatically if the archive later links to a matching blog post.
When new rows are added, the workflow also updates the rolling `Provider announcements triage` issue (labelled `tracking`) and posts a comment listing that day's additions so they trigger a notification.

The filters err on catching too much: marking a row ➖ takes a second, and a missed post is what the tables are for.
With `garysassano/news-archive` checked out next to this repository, `../news-archive/inbox/update.sh --news-dir docs/news --explain <provider>` shows which rule matched each post without modifying any Markdown file, and `../news-archive/inbox/check.sh --news-dir docs/news` validates the tables.

Biome skips only the three generated tables (`aws.md`, `cloudflare.md`, `github.md`): it pads table columns to the widest cell, so one longer title would rewrite every row and turn a status change into a conflict.
`README.md` and `filters.yaml` are still formatted by Biome.

## Status

| Status | Meaning                                                  |
| ------ | -------------------------------------------------------- |
| 🆕     | Not looked at yet                                        |
| 👀     | Watching (preview or waiting on upstream; revisit at GA) |
| ⬜     | Wanted in omnifob, not done yet: link the issue in Notes |
| ✅     | Done: name the PR or release in Notes                    |
| ➖     | Does not affect omnifob                                  |

When a change implements an announcement or rules it out, set its status in the same PR.

# Branch protection (manual)

Branch protection and repository rulesets require GitHub Pro on private repositories. This document records the settings to apply once the account is upgraded (or the repository is made public).

## Target branch

`main`

## Required status checks

- `pqc-guard / scan` (the dogfood workflow job)
- Require branches to be up to date before merging: **enabled**

## Pull request reviews

- Required approving reviews: **1**
- Dismiss stale reviews when new commits are pushed: **enabled**
- Require review from code owners: optional

## Restrictions

- Allow force pushes: **disabled**
- Allow deletions: **disabled**
- Require linear history: **enabled** (optional, matches the merge-based workflow)

## How to apply

With GitHub Pro (or a public repo), run:

```bash
gh api --method PUT repos/bigwalkdoe/pqc-guard/branches/main/protection \
  -H "Accept: application/vnd.github+json" \
  -f required_status_checks[strict]=true \
  -f 'required_status_checks[contexts][]=pqc-guard / scan' \
  -f required_pull_request_reviews[required_approving_review_count]=1 \
  -f required_pull_request_reviews[dismiss_stale_reviews]=true \
  -f enforce_admins=true \
  -f restrictions=null \
  -f allow_force_pushes=false \
  -f allow_deletions=false \
  -f required_linear_history=true
```

Verify with:

```bash
gh api repos/bigwalkdoe/pqc-guard/branches/main/protection
```

## Notes

- The dogfood workflow (`.github/workflows/pqc-guard.yml`) must have run at least once on a pull request before its check name appears in the protection UI.
- The release workflow runs only on `v*` tags and is not a required PR check.
- Re-run this after adding new required workflows.

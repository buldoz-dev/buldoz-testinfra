# GitHub provider test infrastructure (planned)

Nothing here yet. What will go here (decided 12-19, buldoz
`docs/plan/multicloud-probe.md` Part 3 "Decided"):

- **sandbox**: the organization `buldoz-sandbox` (Free plan), apart from
  buldoz-dev (its public repositories, Pages, the `buldoz-ci` App, secrets);
  organization-level types need its admin;
- **App**: `buldoz-sandbox-tests`, installed on that organization only, with
  the admin permissions the tests need (repository and organization
  administration, contents, issues), which `buldoz-ci` must never have;
- **runner**: GitHub Actions in a repository of `buldoz-sandbox` (that
  organization's own free minutes, not buldoz-dev's), with the sandbox App's
  installation token; results reported to buldoz-dev through `buldoz-ci`
  (`shared/github.py`);
- **cleanup**: the App lists the sandbox's repositories created more than 24 h
  ago and deletes them, as the janitor of each night and a weekly job.

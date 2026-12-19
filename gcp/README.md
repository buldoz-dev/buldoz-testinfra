# GCP test infrastructure (planned)

Nothing here yet. What will go here (decided 12-19, buldoz
`docs/plan/multicloud-probe.md` Part 3 "Decided"), once buldoz-gcp exists:

- **bootstrap**: a `gcloud` script run once in Cloud Shell: the project
  `buldoz-tests` and its billing link, the APIs, the runner's service account,
  the state bucket, a Cloud Build trigger started by a Cloud Scheduler job, a
  budget ($5/month, alerts at 50/90/100 %);
- **test-infra**: a Buldoz stack applied by the deploy job (through
  hashicorp/google on the plain path first, then the native drivers);
- **runner**: Cloud Build (free tier: 2,500 build-minutes a month) on the
  schedule, as the build's own service account: no key, no federation; it runs
  buldoz-gcp's conformance suite at the commit under test;
- **GitHub**: the `buldoz-ci` App's GCP private key in Secret Manager; tokens
  narrowed to the reported repositories (`shared/github.py`);
- **cleanup**: the sweep by ownership labels (`shared/sweep.py`, discovery
  through Cloud Asset Inventory `searchAllResources` on
  `labels.buldoz-managed-by:*` plus the `bdz-t-<run>` name prefix for types
  without labels), then a janitor (`shared/nuke.py` around gcp-nuke, or
  deletion in dependency order of what is older than 6 h: firewalls and
  subnetworks before networks).

Free types first: networks, subnetworks, firewall rules, empty buckets.

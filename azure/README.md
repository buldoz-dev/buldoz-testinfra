# Azure test infrastructure (planned)

Nothing here yet. What will go here (decided 12-19, buldoz
`docs/plan/multicloud-probe.md` Part 3 "Decided"), once buldoz-azure exists:

- **bootstrap**: a Bicep template deployed once from Cloud Shell: a resource
  group, a user-assigned managed identity, storage for the state, a Container
  Apps job on a cron, a budget (€5/month, alerts at 50/90/100 %; pay-as-you-go
  has no spending limit, Defender plans stay off) on the `buldoz-tests`
  subscription;
- **test-infra**: a Buldoz stack applied by the deploy job (through
  hashicorp/azurerm on the plain path first, then the native drivers);
- **runner**: the Container Apps job (monthly free grant) as its managed
  identity: no secret, no federation; it runs buldoz-azure's conformance suite
  at the commit under test;
- **GitHub**: the `buldoz-ci` App's Azure private key in Key Vault; tokens
  narrowed to the reported repositories (`shared/github.py`);
- **cleanup**: the sweep by ownership tags (`shared/sweep.py`, discovery
  through Resource Graph on `tags['buldoz:managed-by']` and the `bdz-t-` name
  prefix), then a janitor (`shared/nuke.py` around azure-nuke, or old resource
  groups deleted whole).

Free types first: resource groups, virtual networks, subnets, network security
groups.

# Production in the European Union: a second, complete deployment in its own
# account (deploy/runbooks/eu-region.md), applied only when a contract needs
# it. The deploy workflow adds domain, zone_id, alert_email, abuse_email,
# the images and peer_hosts from the GitHub "eu-production" environment.
env                 = "prod"
desired_tasks       = 2
max_tasks           = 6
deletion_protection = true
uptime_check        = true
fixtures            = false
db_class            = "db.t4g.small"
db_multi_az         = true

# Owners who asked not to be checked (runbook: abuse complaint). Each entry
# covers the domain and its subdomains. From Stage 1, add opt-outs to the
# database instead (scripts/optout.sh): they apply within a minute, with no
# deploy. Entries here still work.
opt_out_domains = []

# The deadline-day sweeps run from the US deployment only.
sweep_schedules = {}

# Stage 2: the GitHub App. The deploy workflow adds app_domain, app_image,
# scan_image, github_app_id and github_client_id from the GitHub
# "eu-production" environment. The same App serves both regions.
app_tasks = 2

# Stage 3: runner control (runner.tf). The deploy workflow adds
# runner_domain from the GitHub environment's RUNNER_DOMAIN.
runner_tasks = 2

# Stage 5: the region (RES-1 checks it against env/eu-prod.hcl, the
# backend file, so the state stays in the EU too).
region          = "eu-central-1"
region_code     = "eu"
elb_log_account = "054676820928"

# Stage 6: the shared cell of the region.
cell = ""

# Production. The deploy workflow adds domain, zone_id, alert_email,
# abuse_email and the four images from the GitHub "production" environment.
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

# Deadline-day sweeps (Stage 1 plan, Section 11): two rehearsals, and the
# real run half an hour after enforcement begins. Times are UTC.
sweep_schedules = {
  "rehearsal-1" = "2027-03-01T09:00:00"
  "rehearsal-2" = "2027-03-08T09:00:00"
  "deadline"    = "2027-03-15T00:30:00"
}

# Stage 2: the GitHub App. The deploy workflow adds app_domain, app_image,
# scan_image, github_app_id and github_client_id from the GitHub
# "production" environment.
app_tasks = 2

# Stage 3: runner control (runner.tf). The deploy workflow adds
# runner_domain from the GitHub environment's RUNNER_DOMAIN.
runner_tasks = 2

# Stage 5: the region (RES-1 checks it against env/prod.hcl, the backend
# file). The deploy workflow adds peer_hosts from the GitHub environment's
# PEER_HOSTS once the EU deployment exists.
region          = "us-east-1"
region_code     = "us"
elb_log_account = "127311923021"

# Stage 6: the shared cell of the region.
cell = ""

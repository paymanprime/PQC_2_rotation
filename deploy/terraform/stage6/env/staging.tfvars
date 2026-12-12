# Staging: a copy of production with one task, a smaller database, one NAT
# gateway and the validation fixtures. The deploy workflow adds domain,
# zone_id, alert_email, abuse_email and the four images from the GitHub
# "staging" environment.
env                 = "staging"
desired_tasks       = 1
max_tasks           = 2
deletion_protection = false
uptime_check        = true
fixtures            = true
db_class            = "db.t4g.micro"
opt_out_domains     = []

# M3 needs a scheduled run in staging against at least 500 names before
# 29 January, compared with a previous run (started by hand beforehand).
sweep_schedules = {
  "staging-dry-run" = "2027-01-27T09:00:00"
}

# Stage 2: the GitHub App. The deploy workflow adds app_domain, app_image,
# scan_image, github_app_id and github_client_id from the GitHub
# "staging" environment.
app_tasks = 1

# Stage 3: runner control (runner.tf). The deploy workflow adds
# runner_domain from the GitHub environment's RUNNER_DOMAIN.
runner_tasks = 1

# Stage 5: the region (RES-1 checks it against env/staging.hcl, the backend
# file). The deploy workflow adds peer_hosts from the GitHub environment's
# PEER_HOSTS once the EU deployment exists.
region          = "us-east-1"
region_code     = "us"
elb_log_account = "127311923021"

# Stage 6: the shared cell of the region.
cell = ""

# Production. The deploy workflow adds domain, zone_id, alert_email,
# abuse_email and image from the GitHub "production" environment.
env                 = "prod"
desired_tasks       = 2
max_tasks           = 6
deletion_protection = true
uptime_check        = true
fixtures            = false

# Owners who asked not to be checked (runbook: abuse complaint). Each entry
# covers the domain and its subdomains.
opt_out_domains = []

# Staging: a copy of production with one task and the validation fixtures.
# The deploy workflow adds domain, zone_id, alert_email, abuse_email and
# image from the GitHub "staging" environment.
env                 = "staging"
desired_tasks       = 1
max_tasks           = 2
deletion_protection = false
uptime_check        = true
fixtures            = true
opt_out_domains     = []

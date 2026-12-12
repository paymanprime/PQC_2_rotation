# The example dedicated cell (S6.8): the whole of production for one
# customer, in its own AWS account, with its own state, network, database,
# keys and lab (deploy/runbooks/dedicated-cell.md). The deploy workflow adds
# domain, zone_id, alert_email, abuse_email, the images, app_domain,
# github_app_id, github_client_id, runner_domain and peer_hosts from the
# GitHub "ded-bigco" environment. Its address ranges do not overlap the
# shared cells', so the cell can be peered with the customer later.
env                 = "prod"
cell                = "ded-bigco"
region              = "us-east-1"
region_code         = "us"
elb_log_account     = "127311923021"
desired_tasks       = 2
max_tasks           = 6
deletion_protection = true
uptime_check        = false
fixtures            = false
db_class            = "db.t4g.small"
db_multi_az         = true
opt_out_domains     = []
sweep_schedules     = {}
app_tasks           = 2
runner_tasks        = 2
vpc_cidr            = "10.22.0.0/16"

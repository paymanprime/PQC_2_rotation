# The validation profile, layered on staging.tfvars for the breadth and load
# runs of the Stage 0 plan (Section 16), then removed by a normal deploy:
#
#   terraform apply -var-file=env/staging.tfvars -var-file=env/validation.tfvars ...
#
# (the deploy workflow does this when run by hand with "validation profile").
#
# The runs go through the public API from one client address, so the
# per-client limits are raised; the load test needs fresh checks of the same
# fixture names, so the cache is off and the per-name and per-address limits
# are raised. Production never runs with these values.
max_tasks           = 6
waf_checks_per_5min = 20000
app_env = {
  CLIENT_PER_MIN = "2000"
  CLIENT_BURST   = "200"
  HOST_PER_MIN   = "2000"
  HOST_BURST     = "200"
  TARGET_PER_MIN = "10000"
  TARGET_BURST   = "1000"
  CACHE_TTL      = "0s"
}


# Changelog

Releases of the `autopilot` command-line tool. The release workflow
publishes the section whose heading matches the tag.

## v0.1.0 (planned: 13 January 2027)

First release for design partners (Stage 1, M2).

- `scan` finds the certificates whose issuance a file controls (certbot,
  acme.sh, lego, Caddy, Traefik, cert-manager, Terraform and CloudFormation
  ACM, and `aws acm describe-certificate` output) and ranks them by the date
  action is due.
- `fix` writes the change for one finding and keeps the original; `verify`
  checks that it applies cleanly (V1), that the chain policy holds (V7) and
  that it rolls back exactly (V8); `evidence` writes the evidence record,
  and closes it with a passing self-check; `rollback` restores the original.
- `deadline` computes the last safe issuance date; `sweep` re-checks a list
  of names.

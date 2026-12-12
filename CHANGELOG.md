# Changelog

Releases of the `autopilot` command-line tool and, from Stage 3, of the
customer-side runner. The release workflow publishes the section whose
heading matches the tag.

## v0.4.0 (planned: Stage 5, M9, with version 2.1)

The verifier as a check in the customer's own CI.

- `autopilot-verify` for Linux (amd64, arm64), as
  `autopilot-verify_<version>_linux_<arch>.tar.gz` in `SHA256SUMS`, signed
  with the release's ML-DSA-65 key and Sigstore like every other file.
- It judges a change by scanning the base and head trees: a setting made
  weaker, post-quantum protection lost or a file that stops parsing fails
  the check; it writes SARIF (GitHub code scanning) and a Code Quality
  report (GitLab merge requests).
- The GitHub Action `paymanprime/rotation_pqc/ci/github/verify` and the
  GitLab CI/CD component `ci/gitlab/templates/verify.yml` download it and
  check it against the SHA-256 you pin.

## v0.3.0 (planned: Stage 3, M6)

The customer-side runner, for canaries and host-key rotation.

- `autopilot-runner` for Linux (amd64, arm64), and its image
  `ghcr.io/paymanprime/autopilot-runner` by digest, signed by the release
  workflow; the Helm chart is `deploy/helm/autopilot-runner`.
- Outbound only: it connects to the runner endpoint with an ML-DSA-65
  certificate from our CA, over TLS 1.3 with X25519MLKEM768, and never
  listens on a port.
- It probes only the endpoints and reads only the logs its allow-list
  names, refuses cloud metadata addresses, and sends back counts and SSH
  client identities, never log lines.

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

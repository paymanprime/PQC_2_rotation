# Running the lab matrix

A key-exchange change is opened as a pull request only when a lab run
stands behind its template on the server version the change depends on
(`internal/labruns`). This is how runs are made.

## Where

- **The lab** (`-where lab`): the host in the lab account
  (`deploy/terraform/lab`), reached through Session Manager. It has Docker
  with gVisor, and the load-balancer policy twin in its VPC.
- **Anywhere else** (`-where sandbox`): a developer machine or CI. The
  same code and the same properties, labelled so that a reviewer can tell.

## Go, sshd and nginx

From the repository root on the lab host:

    docker build -f deploy/lab/Dockerfile -t autopilot-labrun .
    mkdir -p /tmp/runs
    docker run --rm --runtime=runsc -v /tmp/runs:/out autopilot-labrun \
      -out /out -where lab -only go,sshd,nginx -nginx /usr/sbin/nginx

This covers the Go templates on Go 1.27, sshd on the OpenSSH that Debian 13
ships, and nginx on Debian 13's OpenSSL 3.5. A run for another Go, OpenSSH
or OpenSSL version needs an image with that version: change the base image
or the packages, and run again.

The CI job `lab-matrix` does the same on every push, with `-where
sandbox`, and keeps the runs as a build artifact.

## The load-balancer twin

    terraform -chdir=deploy/terraform/lab output -json twin_listeners > /tmp/twin.json
    docker run --rm --runtime=runsc -v /tmp:/work autopilot-labrun \
      -out /work/runs -where lab -only elb -twin /work/twin.json -twin-name twin.lab.example.com

The twin's certificate is a public one, so the system roots verify it.

## Committing runs

Copy the files into `internal/labruns/runs/`, run `go test ./internal/labruns`
(it refuses a file whose digest does not match), read each file (baseline,
candidate, every peer's result in all three roles, the properties), and
commit them in a pull request of their own. A failing run may be committed
too: the App then shows the change as unverified and says which property
failed.

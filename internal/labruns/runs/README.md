# Lab runs

Each JSON file here is one run written by `cmd/labrun`: a key-exchange
template, the server version it ran on, the peers in the matrix, and the
properties V2 to V6 and V8. V4 (no peer downgraded through the tampering
intermediary) is advisory: a failure names the peer and does not withhold
the change. The files are embedded in the App at build
time; a change whose template and server version have no passing run here is
shown as unverified and cannot be opened as a pull request.

A run stands behind its template for 35 days (`labruns.MaxAge`): the lab
runs again every month (the rollback rehearsal, `.github/workflows/rehearsal.yml`
and the lab host's schedule), and a template whose latest run is older, or
whose rehearsal failed, is not offered. `cmd/labrun -prune` replaces the
runs a new run supersedes.

Do not edit a run by hand: its digest covers every field, and the registry
refuses a file whose digest does not match. Run the lab again instead.

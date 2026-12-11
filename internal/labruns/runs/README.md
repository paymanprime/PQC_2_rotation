# Lab runs

Each JSON file here is one run written by `cmd/labrun`: a key-exchange
template, the server version it ran on, the peers in the matrix, and the
properties V2, V3, V5, V6 and V8. The files are embedded in the App at build
time; a change whose template and server version have no passing run here is
shown as unverified and cannot be opened as a pull request.

Do not edit a run by hand: its digest covers every field, and the registry
refuses a file whose digest does not match. Run the lab again instead.

# Third-party code

Source copied unchanged from upstream, so that builds fetch nothing and a
reviewer can compare it with the original. `scripts/third-party.sh verify`
clones each module at the recorded commit and compares every file.

| Directory | Module | Version | Commit | Licence |
|---|---|---|---|---|
| `pq/` | `github.com/lib/pq` | v1.12.3 | `1f3e3d92865dd313b4e146968684d7e3836c76e8` | MIT |

`go.mod` points the module at the copy with a `replace` directive. The
PostgreSQL driver is imported only by the programs (`cmd/`) and by tests;
library code uses `database/sql` alone.

To update: change the version and commit in this table and in
`scripts/third-party.sh`, run `scripts/third-party.sh update`, and review
the upstream changelog.

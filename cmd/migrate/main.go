// Command migrate is the one-off database task: it applies pending
// migrations as the database owner and sets up the role the services log
// in as. It also manages the opt-out list, which is kept in the database
// from Stage 1. It connects with DATABASE_URL if set, otherwise with the
// standard PG* variables (PGHOST, PGUSER, PGPASSWORD, PGSSLMODE, ...), which
// is how the migration task receives the owner credentials RDS manages.
//
//	migrate                          apply migrations; (re)set role APP_ROLE (default app) to APP_PASSWORD
//	migrate status                   list applied and pending migrations
//	migrate optout add DOMAIN REASON add an opt-out and stop watches of the domain
//	migrate optout remove DOMAIN
//	migrate optout list
package main

import (
	"context"
	"database/sql"
	"fmt"
	"io"
	"os"
	"strings"
	"time"

	_ "github.com/lib/pq"

	"github.com/paymanprime/rotation_pqc/internal/pgstore"
	"github.com/paymanprime/rotation_pqc/internal/schema"
)

func main() {
	os.Exit(run(os.Args[1:], os.Getenv, os.Stdout, os.Stderr))
}

func run(args []string, getenv func(string) string, stdout, stderr io.Writer) int {
	db, err := sql.Open("postgres", getenv("DATABASE_URL"))
	if err != nil {
		fmt.Fprintln(stderr, "migrate: bad DATABASE_URL")
		return 1
	}
	defer db.Close()
	ctx, cancel := context.WithTimeout(context.Background(), 5*time.Minute)
	defer cancel()
	if err := command(ctx, db, args, getenv, stdout); err != nil {
		fmt.Fprintln(stderr, "migrate:", err)
		return 1
	}
	return 0
}

func command(ctx context.Context, db *sql.DB, args []string, getenv func(string) string, out io.Writer) error {
	if len(args) == 0 || args[0] == "apply" {
		pw := getenv("APP_PASSWORD")
		if pw == "" {
			return fmt.Errorf("APP_PASSWORD is required")
		}
		role := getenv("APP_ROLE")
		if role == "" {
			role = "app"
		}
		applied, err := schema.Apply(ctx, db)
		for _, v := range applied {
			fmt.Fprintln(out, "applied", v)
		}
		if err != nil {
			return err
		}
		if len(applied) == 0 {
			fmt.Fprintln(out, "no pending migrations")
		}
		if err := schema.SetAppRole(ctx, db, role, pw); err != nil {
			return err
		}
		fmt.Fprintf(out, "role %s: password set, grants applied\n", role)
		return nil
	}
	switch args[0] {
	case "status":
		ms, err := schema.Migrations()
		if err != nil {
			return err
		}
		have := map[string]string{}
		rows, err := db.QueryContext(ctx, `SELECT version, applied_at::text FROM schema_migrations`)
		if err == nil {
			for rows.Next() {
				var v, at string
				rows.Scan(&v, &at)
				have[v] = at
			}
			rows.Close()
		}
		for _, m := range ms {
			if at, ok := have[m.Version]; ok {
				fmt.Fprintf(out, "%s  applied %s\n", m.Version, at)
			} else {
				fmt.Fprintf(out, "%s  pending\n", m.Version)
			}
		}
		return nil
	case "optout":
		d := &pgstore.DB{SQL: db}
		switch {
		case len(args) >= 4 && args[1] == "add":
			n, err := d.AddOptOut(ctx, args[2], strings.Join(args[3:], " "), time.Now())
			if err != nil {
				return err
			}
			fmt.Fprintf(out, "opted out %s and its subdomains; stopped %d watches\n", args[2], n)
			return nil
		case len(args) == 3 && args[1] == "remove":
			ok, err := d.RemoveOptOut(ctx, args[2])
			if err != nil {
				return err
			}
			if !ok {
				return fmt.Errorf("%s is not on the list", args[2])
			}
			fmt.Fprintln(out, "removed", args[2])
			return nil
		case len(args) == 2 && args[1] == "list":
			ds, err := d.OptOuts(ctx)
			if err != nil {
				return err
			}
			for _, x := range ds {
				fmt.Fprintln(out, x)
			}
			return nil
		}
	}
	return fmt.Errorf("usage: migrate [apply | status | optout add DOMAIN REASON | optout remove DOMAIN | optout list]")
}

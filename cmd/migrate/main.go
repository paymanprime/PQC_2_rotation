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
//
// Stage 5:
//
//	migrate                          also records AUTOPILOT_REGION (us or eu) as this database's region, once
//	migrate tenant add NAME          create a tenant with no GitHub installation (a GitLab-only customer); prints its ID
//	migrate sso set TENANT ISSUER CLIENT_ID DOMAIN[,DOMAIN...]
//	                                 set a tenant's identity provider; the secret is read from SSO_CLIENT_SECRET
//	                                 and sealed with DATA_KEYS
//	migrate sso enforce TENANT on|off
//	                                 break glass: change enforcement when the provider cannot be signed in through
//
// Stage 6:
//
//	migrate support access TENANT TICKET PERSON REASON...
//	                                 record, before opening a tenant's data, that PERSON of the company's staff is
//	                                 doing so for TICKET; the record is in the tenant's own audit log (SUP-1)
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
	"github.com/paymanprime/rotation_pqc/internal/platform"
	"github.com/paymanprime/rotation_pqc/internal/schema"
	"github.com/paymanprime/rotation_pqc/internal/seal"
	"github.com/paymanprime/rotation_pqc/internal/store"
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
		if r := getenv("AUTOPILOT_REGION"); r != "" {
			if err := schema.SetRegion(ctx, db, r); err != nil {
				return err
			}
			fmt.Fprintf(out, "region %s\n", r)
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
	case "tenant":
		if len(args) == 3 && args[1] == "add" {
			return addTenant(ctx, db, args[2], out)
		}
	case "sso":
		switch {
		case len(args) == 6 && args[1] == "set":
			return setSSO(ctx, db, args[2], args[3], args[4], args[5], getenv, out)
		case len(args) == 4 && args[1] == "enforce" && (args[3] == "on" || args[3] == "off"):
			d := &store.DB{SQL: db}
			if err := d.SetSSOEnforced(ctx, args[2], args[3] == "on", "operator", time.Now()); err != nil {
				return err
			}
			fmt.Fprintf(out, "single sign-on enforcement %s for %s (recorded in its evidence chain)\n", args[3], args[2])
			return nil
		}
	case "support":
		if len(args) >= 6 && args[1] == "access" {
			d := &store.DB{SQL: db}
			seq, err := d.SupportAccess(ctx, args[2], args[4], args[3], strings.Join(args[5:], " "), time.Now())
			if err != nil {
				return err
			}
			fmt.Fprintf(out, "support.access recorded as event %d of %s's audit log (ticket %s, %s)\n", seq, args[2], args[3], args[4])
			return nil
		}
	}
	return fmt.Errorf("usage: migrate [apply | status | optout add DOMAIN REASON | optout remove DOMAIN | optout list | " +
		"tenant add NAME | sso set TENANT ISSUER CLIENT_ID DOMAINS | sso enforce TENANT on|off | support access TENANT TICKET PERSON REASON]")
}

// addTenant creates a tenant in this database's region and has the other
// regions told where it is.
func addTenant(ctx context.Context, db *sql.DB, name string, out io.Writer) error {
	name = strings.TrimSpace(name)
	if name == "" || len(name) > 100 {
		return fmt.Errorf("tenant name %q", name)
	}
	d := &store.DB{SQL: db}
	id, err := d.AddTenant(ctx, name)
	if err != nil {
		return err
	}
	var reg string
	if err := db.QueryRowContext(ctx, `SELECT region FROM tenant WHERE id = $1`, id).Scan(&reg); err != nil {
		return err
	}
	if _, err := d.SetDirectory(ctx, "tenant:"+id, reg); err != nil {
		return err
	}
	if _, err := d.Enqueue(ctx, id, "region.redeliver", "tenant:"+id, map[string]string{"key": "tenant:" + id, "region": reg}); err != nil {
		return err
	}
	fmt.Fprintf(out, "tenant %s (%s) in region %s; its people sign in at /sso/%s/login once its identity provider is set\n", id, name, reg, id)
	return nil
}

func setSSO(ctx context.Context, db *sql.DB, tenant, issuer, client, domains string, getenv func(string) string, out io.Writer) error {
	keys, err := seal.Parse(getenv("DATA_KEYS"))
	if err != nil {
		return fmt.Errorf("DATA_KEYS: %w", err)
	}
	secret := getenv("SSO_CLIENT_SECRET")
	if secret == "" {
		return fmt.Errorf("SSO_CLIENT_SECRET is required")
	}
	if !strings.HasPrefix(issuer, "https://") {
		return fmt.Errorf("the issuer must be an https URL")
	}
	sealed, err := keys.Seal(platform.SSOSecretOwner(tenant), []byte(secret))
	if err != nil {
		return err
	}
	var ds []string
	for _, x := range strings.Split(strings.ToLower(domains), ",") {
		if x = strings.TrimSpace(x); x != "" {
			ds = append(ds, x)
		}
	}
	d := &store.DB{SQL: db}
	if err := d.SetSSO(ctx, tenant, store.SSOConnection{Issuer: issuer, ClientID: client, SecretSealed: sealed, AllowedDomains: ds, ChangedBy: "operator"}, time.Now()); err != nil {
		return err
	}
	fmt.Fprintf(out, "identity provider %s set for %s; enforcement is off until turned on from a sign-in through it\n", issuer, tenant)
	return nil
}

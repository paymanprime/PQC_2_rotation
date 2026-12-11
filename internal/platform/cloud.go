package platform

import (
	"context"
	"encoding/json"
	"errors"
	"fmt"
	"time"

	"github.com/paymanprime/rotation_pqc/internal/awsconn"
	"github.com/paymanprime/rotation_pqc/internal/store"
)

type cloudPayload struct {
	Connection string   `json:"connection"`
	Regions    []string `json:"regions,omitempty"` // older jobs carried the regions; the connection holds them now
}

// scanCloud assumes the customer's role and stores the inventory. The
// worker's own AWS identity can do nothing but sts:AssumeRole on roles
// that name our account and carry the tenant's external identifier.
//
// Each scan first queues the next day's, so a scan that fails (the role
// not created yet, or removed) does not end the daily chain; the chain
// ends when the connection is removed. The key carries the date, so a
// scan run by hand does not start a second chain.
func (p *Platform) scanCloud(ctx context.Context, j *store.Job) error {
	if p.AWS == nil {
		return fmt.Errorf("no AWS client configured")
	}
	var cp cloudPayload
	if err := json.Unmarshal(j.Payload, &cp); err != nil {
		return err
	}
	conn, err := p.DB.AWSConnectionByID(ctx, j.Tenant, cp.Connection)
	if errors.Is(err, store.ErrNotFound) {
		return nil
	}
	if err != nil {
		return err
	}
	if conn.Removed {
		return nil
	}
	next := p.now().Add(CloudEvery).UTC().Format("2006-01-02")
	if _, err := p.DB.EnqueueAfter(ctx, j.Tenant, "scan.cloud", conn.ID+"/daily/"+next, cloudPayload{Connection: conn.ID}, CloudEvery); err != nil {
		return err
	}
	regions := conn.Regions
	if len(regions) == 0 {
		regions = cp.Regions
	}
	inv, err := awsconn.Scan(ctx, p.AWS, conn.RoleARN, conn.ExternalID, j.Tenant, regions, p.now(), p.Margin)
	if err != nil {
		return err
	}
	var fs []store.Finding
	for _, it := range inv.Certs {
		f := it.Finding
		loc, _ := json.Marshal(map[string]any{"connection": conn.ID, "arn": f.File, "region": f.Meta["region"], "subject": f.Subject, "in_use_by": f.Meta["in_use_by"]})
		det, _ := json.Marshal(map[string]string{"reason": it.Reason, "chain": it.Catalogue.Chain, "dates_from": it.DatesFrom})
		var due *time.Time
		if !it.Due.IsZero() {
			d := it.Due
			due = &d
		}
		fs = append(fs, store.Finding{FID: "aws-" + f.ID, Surface: "cert", Rule: "cert.acm.key-type", Client: f.Client, Location: loc,
			Current: f.KeyType, Target: it.Target, Status: it.Status, Due: due, Detail: det})
	}
	for _, l := range inv.Listeners {
		loc, _ := json.Marshal(map[string]any{"connection": conn.ID, "arn": l.File, "subject": l.Subject})
		det, _ := json.Marshal(map[string]string{"reason": l.Reason, "check": l.Check})
		fs = append(fs, store.Finding{FID: "aws-" + l.ID, Surface: "tls", Rule: l.Rule, Client: l.Client, Location: loc,
			Current: l.Current, Target: l.Target, Status: string(l.Status), Detail: det})
	}
	if err := p.DB.SaveCloudScan(ctx, j.Tenant, conn.ID, fs, p.now()); err != nil {
		return err
	}
	if len(inv.Problems) > 0 && p.Log != nil {
		p.Log.Warn("cloud scan incomplete", "tenant", j.Tenant, "problems", inv.Problems)
	}
	return nil
}

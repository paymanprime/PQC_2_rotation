// Package scantask is the program that runs inside the sandbox: one
// Fargate task per scan, with no task role, no credentials and no route
// to the internet. Its environment carries a presigned URL to read one
// archive and another to write one result; S3 is reached through the
// subnet's gateway endpoint. It exits non-zero on any failure.
package scantask

import (
	"bytes"
	"context"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"net/http"
	"time"

	"github.com/paymanprime/rotation_pqc/internal/scanjob"
)

// Env is what the dispatcher passes in container overrides.
type Env struct {
	ArchiveURL string `json:"ARCHIVE_URL"`
	ResultURL  string `json:"RESULT_URL"`
	Now        string `json:"SCAN_NOW"`    // RFC 3339; the dispatcher's clock, so a scan is reproducible
	Margin     string `json:"SCAN_MARGIN"` // Go duration
	MaxArchive int64  `json:"-"`
}

func FromEnviron(get func(string) string) Env {
	return Env{ArchiveURL: get("ARCHIVE_URL"), ResultURL: get("RESULT_URL"), Now: get("SCAN_NOW"), Margin: get("SCAN_MARGIN")}
}

func (e Env) Pairs() []map[string]string {
	var out []map[string]string
	b, _ := json.Marshal(e)
	var m map[string]string
	json.Unmarshal(b, &m)
	for _, k := range []string{"ARCHIVE_URL", "RESULT_URL", "SCAN_NOW", "SCAN_MARGIN"} {
		out = append(out, map[string]string{"name": k, "value": m[k]})
	}
	return out
}

// Main fetches the archive, scans it and uploads the result.
func Main(ctx context.Context, e Env, hc *http.Client) error {
	if e.MaxArchive == 0 {
		e.MaxArchive = 256 << 20
	}
	now, err := time.Parse(time.RFC3339, e.Now)
	if err != nil {
		return fmt.Errorf("SCAN_NOW: %w", err)
	}
	margin, err := time.ParseDuration(e.Margin)
	if err != nil {
		return fmt.Errorf("SCAN_MARGIN: %w", err)
	}
	req, _ := http.NewRequestWithContext(ctx, "GET", e.ArchiveURL, nil)
	resp, err := hc.Do(req)
	if err != nil {
		return err
	}
	defer resp.Body.Close()
	if resp.StatusCode != 200 {
		return fmt.Errorf("archive: %d", resp.StatusCode)
	}
	archive, err := io.ReadAll(io.LimitReader(resp.Body, e.MaxArchive+1))
	if err != nil {
		return err
	}
	if int64(len(archive)) > e.MaxArchive {
		return errors.New("archive too large")
	}
	res, err := scanjob.Run(bytes.NewReader(archive), scanjob.Input{Now: now, Margin: margin})
	if err != nil {
		return err
	}
	var buf bytes.Buffer
	if err := scanjob.Encode(&buf, res); err != nil {
		return err
	}
	put, _ := http.NewRequestWithContext(ctx, "PUT", e.ResultURL, &buf)
	put.ContentLength = int64(buf.Len())
	r2, err := hc.Do(put)
	if err != nil {
		return err
	}
	r2.Body.Close()
	if r2.StatusCode != 200 {
		return fmt.Errorf("result upload: %d", r2.StatusCode)
	}
	return nil
}

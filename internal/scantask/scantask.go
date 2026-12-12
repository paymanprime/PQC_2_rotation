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
	"strings"
	"time"

	"github.com/paymanprime/rotation_pqc/internal/kex"
	"github.com/paymanprime/rotation_pqc/internal/scanjob"
)

// Env is what the dispatcher passes in container overrides.
type Env struct {
	ArchiveURL string `json:"ARCHIVE_URL"`
	ResultURL  string `json:"RESULT_URL"`
	Now        string `json:"SCAN_NOW"`    // RFC 3339; the dispatcher's clock, so a scan is reproducible
	Margin     string `json:"SCAN_MARGIN"` // Go duration
	// Versions people told us, empty when unknown: the OpenSSL nginx runs
	// with ("3.5.0"), the OpenSSH sshd is ("9.6") and the Go toolchain
	// that builds the code ("1.24").
	OpenSSL string `json:"SCAN_OPENSSL"`
	OpenSSH string `json:"SCAN_OPENSSH"`
	Go      string `json:"SCAN_GO"`
	// The planner's round (Stage 4): a presigned URL to read files that
	// replace the archive's before scanning, and a JSON array of paths
	// whose contents the result returns.
	OverridesURL string `json:"OVERRIDES_URL"`
	Extract      string `json:"SCAN_EXTRACT"`
	MaxArchive   int64  `json:"-"`
}

var envNames = []string{"ARCHIVE_URL", "RESULT_URL", "SCAN_NOW", "SCAN_MARGIN", "SCAN_OPENSSL", "SCAN_OPENSSH", "SCAN_GO", "OVERRIDES_URL", "SCAN_EXTRACT"}

func FromEnviron(get func(string) string) Env {
	return Env{ArchiveURL: get("ARCHIVE_URL"), ResultURL: get("RESULT_URL"), Now: get("SCAN_NOW"), Margin: get("SCAN_MARGIN"),
		OpenSSL: get("SCAN_OPENSSL"), OpenSSH: get("SCAN_OPENSSH"), Go: get("SCAN_GO"), OverridesURL: get("OVERRIDES_URL"), Extract: get("SCAN_EXTRACT")}
}

// EnvFor is the environment that passes in to the task.
func EnvFor(archiveURL, resultURL string, in scanjob.Input) Env {
	e := Env{ArchiveURL: archiveURL, ResultURL: resultURL, Now: in.Now.UTC().Format(time.RFC3339), Margin: in.Margin.String()}
	if in.OpenSSL.Known {
		e.OpenSSL = in.OpenSSL.String()
	}
	if in.SSH.Known {
		e.OpenSSH = fmt.Sprintf("%d.%d", in.SSH.Major, in.SSH.Minor)
	}
	if in.Go[0] != 0 {
		e.Go = fmt.Sprintf("%d.%d", in.Go[0], in.Go[1])
	}
	if len(in.Extract) > 0 {
		b, _ := json.Marshal(in.Extract)
		e.Extract = string(b)
	}
	return e
}

// Input is the scan input the environment describes.
func (e Env) Input() (scanjob.Input, error) {
	now, err := time.Parse(time.RFC3339, e.Now)
	if err != nil {
		return scanjob.Input{}, fmt.Errorf("SCAN_NOW: %w", err)
	}
	margin, err := time.ParseDuration(e.Margin)
	if err != nil {
		return scanjob.Input{}, fmt.Errorf("SCAN_MARGIN: %w", err)
	}
	in := scanjob.Input{Now: now, Margin: margin, OpenSSL: kex.ParseOpenSSL(e.OpenSSL), SSH: kex.ParseOpenSSH(e.OpenSSH),
		Go: kex.ParseGoVersion(e.Go)}
	if e.Extract != "" {
		if err := json.Unmarshal([]byte(e.Extract), &in.Extract); err != nil {
			return in, fmt.Errorf("SCAN_EXTRACT: %w", err)
		}
	}
	return in, nil
}

func (e Env) Pairs() []map[string]string {
	var out []map[string]string
	b, _ := json.Marshal(e)
	var m map[string]string
	json.Unmarshal(b, &m)
	for _, k := range envNames {
		if m[k] == "" && (strings.HasPrefix(k, "SCAN_") && k != "SCAN_NOW" && k != "SCAN_MARGIN" || k == "OVERRIDES_URL") {
			continue
		}
		out = append(out, map[string]string{"name": k, "value": m[k]})
	}
	return out
}

// Main fetches the archive, scans it and uploads the result.
func Main(ctx context.Context, e Env, hc *http.Client) error {
	if e.MaxArchive == 0 {
		e.MaxArchive = 256 << 20
	}
	in, err := e.Input()
	if err != nil {
		return err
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
	if e.OverridesURL != "" {
		req, _ := http.NewRequestWithContext(ctx, "GET", e.OverridesURL, nil)
		resp, err := hc.Do(req)
		if err != nil {
			return err
		}
		defer resp.Body.Close()
		b, err := io.ReadAll(io.LimitReader(resp.Body, 4*scanjob.MaxOverride+1))
		if err != nil {
			return err
		}
		if resp.StatusCode != 200 || len(b) > 4*scanjob.MaxOverride {
			return fmt.Errorf("overrides: %d, %d bytes", resp.StatusCode, len(b))
		}
		if err := json.Unmarshal(b, &in.Overrides); err != nil {
			return fmt.Errorf("overrides: %w", err)
		}
	}
	res, err := scanjob.Run(bytes.NewReader(archive), in)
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

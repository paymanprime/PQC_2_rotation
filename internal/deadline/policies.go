package deadline

import "time"

// Defaults as documented by each client; a collector replaces them with
// the value it finds in the customer's configuration.
var (
	// certbot before 4.0: 30 days before expiry. The systemd timer and the
	// packaged cron job run twice a day.
	CertbotFixed = Policy{Kind: FixedBefore, Before: 30 * Day, Check: 12 * time.Hour, Source: "certbot < 4.0 default"}
	// certbot 4.0 and later: one third of the lifetime left, one half under 10 days.
	CertbotV4 = Policy{Kind: FractionLeft, Fraction: 1.0 / 3, Short: 0.5, ShortBelow: 10 * Day, Check: 12 * time.Hour, Source: "certbot >= 4.0 default"}
	// acme.sh: renew 60 days after issuance; its cron job runs daily.
	AcmeSh = Policy{Kind: AfterIssue, After: 60 * Day, Check: Day, Source: "acme.sh default --days 60"}
	// lego: renew --days 30, run by whatever schedules it (daily assumed).
	Lego = Policy{Kind: FixedBefore, Before: 30 * Day, Check: Day, Source: "lego default --days 30"}
	// cert-manager: renew when one third of the duration remains; it reconciles continuously.
	CertManager = Policy{Kind: FractionLeft, Fraction: 1.0 / 3, Check: time.Hour, Source: "cert-manager default renewBefore"}
	// Caddy: renewal window ratio 1/3, checked every 10 minutes.
	Caddy = Policy{Kind: FractionLeft, Fraction: 1.0 / 3, Check: 10 * time.Minute, Source: "Caddy default renewal_window_ratio"}
	// Traefik: 30 days before expiry for the default 2,160-hour duration, checked daily.
	Traefik = Policy{Kind: FixedBefore, Before: 30 * Day, Check: Day, Source: "Traefik default for certificatesDuration 2160h"}
	// ACM: managed renewal 45 days before expiry; cannot be renewed early.
	ACM = Policy{Kind: FixedBefore, Before: 45 * Day, Check: Day, Source: "ACM managed renewal"}
	// An imported or hand-installed certificate.
	None = Policy{Kind: Manual, Source: "no automatic renewal"}
)

// TraefikFor returns Traefik's rule for a configured certificatesDuration.
// Traefik documents 30 days for 90-day certificates and 10 days for
// durations from 30 to 90 days; below that the rule is not modelled.
func TraefikFor(duration time.Duration) (Policy, bool) {
	switch {
	case duration >= 90*Day:
		return Traefik, true
	case duration >= 30*Day:
		p := Traefik
		p.Before, p.Source = 10*Day, "Traefik for certificatesDuration 30-90 days"
		return p, true
	}
	return Policy{}, false
}

package kex

import (
	"regexp"
	"slices"
	"strconv"
	"strings"
)

var reIngressCurve = regexp.MustCompile(`(?m)^\s+ssl-ecdh-curve:\s*["']?([^"'\n#]+)["']?\s*$`)

// IngressNginx reads the ingress-nginx controller's ConfigMap key
// ssl-ecdh-curve, which the controller writes into nginx's ssl_ecdh_curve.
// Whether a hybrid group can be named depends on the OpenSSL inside the
// controller image, which the repository does not show: always assisted.
func IngressNginx(rel, src string) []Finding {
	if !strings.Contains(src, "kind: ConfigMap") {
		return nil
	}
	var out []Finding
	for _, m := range reIngressCurve.FindAllStringSubmatchIndex(src, -1) {
		val := strings.TrimSpace(src[m[2]:m[3]])
		g := parseGroups(val)
		if slices.ContainsFunc(g.Tiers, func(t []string) bool { return slices.ContainsFunc(t, isHybrid) }) {
			continue
		}
		line := strings.Count(src[:m[0]], "\n") + 1
		f := Finding{Surface: "tls", Client: "ingress-nginx", File: rel, Line: line, Subject: "ConfigMap ssl-ecdh-curve",
			Rule: "tls.groups.explicit-no-hybrid", Current: val, Target: nginxTarget(g), Status: Assisted,
			Reason: "the ConfigMap names the groups and no hybrid; the controller image's OpenSSL decides whether a hybrid can be added",
			Check:  "kubectl -n ingress-nginx exec deploy/ingress-nginx-controller -- nginx -V 2>&1 | grep -i openssl",
			Meta:   map[string]string{"line": strconv.Itoa(line)}}
		f.finish()
		out = append(out, f)
	}
	return out
}

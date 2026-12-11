package main

import "html/template"

// page is deliberately plain: no JavaScript, no third-party resources.
var page = template.Must(template.New("page").Parse(`<!doctype html>
<html lang="en"><head><meta charset="utf-8"><title>Will Chrome still trust this site on 15 March 2027?</title>
<meta name="viewport" content="width=device-width, initial-scale=1"></head><body>
<h1>Will Chrome still trust this site on 15 March 2027?</h1>
<form action="/check" method="get"><input name="host" placeholder="www.example.com" required>
<button>Check</button></form>
{{with .Message}}<p role="alert">{{.}}</p>{{end}}
{{with .Report}}
<h2>{{.Host}}: {{.Verdict}}</h2>
{{with .Problem}}<p>{{.}}</p>{{end}}
{{range .Chains}}<p>{{.Reason}}.{{if .Replaced}} The current certificate expires before 15 March; its replacement must not chain through a P-256 CA key.{{end}}</p>
<table><tr><th>CA certificate</th><th>Key</th><th>Expires</th></tr>
{{range index .ServedPaths 0}}<tr><td>{{.Subject}}</td><td>{{.Key}}{{if .P256}} (affected){{end}}</td><td>{{.NotAfter.Format "2 Jan 2006"}}</td></tr>{{end}}
</table>{{end}}
<p>Post-quantum key exchange with a Chrome-like offer: {{.PQ}}.</p>
{{with .NotProbed}}<p>IPv6 addresses not probed in this version: {{range .}}{{.}} {{end}}</p>{{end}}
<table><tr><th>Address</th><th>Offer</th><th>Result</th></tr>
{{range .Results}}<tr><td>{{.Addr}}</td><td>{{.Offer}}</td><td>{{if .ErrKind}}{{.ErrKind}}{{else}}{{.GroupName}}{{if .HRR}} after a retry{{end}}{{end}}</td></tr>{{end}}
</table>
<p>Checked {{.CheckedAt.Format "2 Jan 2006 15:04 MST"}} against the {{.RootStore}}. Not known: which path Chrome will build when several exist, and roots constrained by date.</p>
{{end}}
<p><a href="/about-probes">About our probes</a></p>
</body></html>`))

// aboutProbes tells site operators what our connections are and how to opt out.
const aboutProbes = `Connections from this service are TLS handshakes to port 443, made when
someone asks this site whether a hostname will still be trusted by Chrome
after 15 March 2027. Each check makes at most twelve handshakes and sends no
application data. Probes leave from one published address, which has a
matching reverse DNS name. To stop checks of your names, write to
abuse@example.com from an address at the domain; opt-outs apply within one
working day.
`

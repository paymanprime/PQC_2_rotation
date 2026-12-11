# Security

## Reporting a vulnerability

Please report security problems privately through GitHub's
**Report a vulnerability** button on this repository (Security, Advisories),
not in a public issue. We reply within two working days.

Of particular interest: any way to make the self-check connect to a private,
internal or link-local address, to its own network, to a port other than
443, to the VPC resolver or to a metadata endpoint, or to send anything but
a TLS handshake; any way to make the alert sign-up send mail to someone who
did not ask beyond one confirmation a day, or to learn who watches a name;
and any way to make `autopilot fix` write outside the files a finding names.

## Verifying a release

Releases of the `autopilot` command-line tool are signed with ML-DSA-65 and
with Sigstore; [`keys/README.md`](keys/README.md) says how to check one
without trusting the download site.

## Our probes

If our probes reach your servers and you want them to stop, the
`/about-probes` page of the running service gives the egress address and the
abuse contact. Opt-outs cover a domain and all its subdomains and apply
within one working day.

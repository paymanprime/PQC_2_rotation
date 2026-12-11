#!/bin/bash
# User data for the incomplete-chain fixture (Amazon Linux 2023). Gets a
# Let's Encrypt certificate for ${host} and serves the leaf alone, without
# its intermediate, so that the self-check reports "incomplete".
set -euxo pipefail

# The instance has no address of its own on the internet until Terraform
# associates the Elastic IP, and the certificate needs the name to point
# here. Wait for both (instance metadata and DNS need no internet access).
public_ip() {
  local t
  t=$(curl -sX PUT http://169.254.169.254/latest/api/token -H 'X-aws-ec2-metadata-token-ttl-seconds: 60')
  curl -s -H "X-aws-ec2-metadata-token: $t" http://169.254.169.254/latest/meta-data/public-ipv4 || true
}
for i in $(seq 1 90); do
  me=$(public_ip)
  if [ -n "$me" ] && getent hosts "${host}" | grep -qw "$me"; then break; fi
  sleep 10
done

dnf install -y nginx python3
python3 -m venv /opt/certbot
/opt/certbot/bin/pip install --upgrade pip certbot
ln -sf /opt/certbot/bin/certbot /usr/bin/certbot

%{ if email != "" ~}
certbot certonly --standalone --non-interactive --agree-tos -m "${email}" -d "${host}"
%{ else ~}
certbot certonly --standalone --non-interactive --agree-tos --register-unsafely-without-email -d "${host}"
%{ endif ~}

cat > /etc/nginx/conf.d/fixture.conf <<'CONF'
server {
    listen 443 ssl;
    server_name ${host};
    # cert.pem is the leaf alone; fullchain.pem would include the intermediate.
    ssl_certificate     /etc/letsencrypt/live/${host}/cert.pem;
    ssl_certificate_key /etc/letsencrypt/live/${host}/privkey.pem;
    location / { return 200 "Rotation autopilot test fixture: leaf without intermediate.\n"; }
}
CONF
systemctl enable --now nginx

# Renew twice a day (Amazon Linux 2023 has systemd timers, not cron). The
# standalone authenticator needs port 80, which the stock nginx
# configuration holds, so nginx is stopped for the renewal.
cat > /etc/systemd/system/certbot-renew.service <<'UNIT'
[Unit]
Description=Renew the fixture's certificate
[Service]
Type=oneshot
ExecStart=/usr/bin/certbot renew --quiet --pre-hook "systemctl stop nginx" --post-hook "systemctl start nginx"
UNIT
cat > /etc/systemd/system/certbot-renew.timer <<'UNIT'
[Unit]
Description=Renew the fixture's certificate twice a day
[Timer]
OnCalendar=*-*-* 03,15:17:00
RandomizedDelaySec=1h
Persistent=true
[Install]
WantedBy=timers.target
UNIT
systemctl daemon-reload
systemctl enable --now certbot-renew.timer

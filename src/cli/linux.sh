# systemd-resolved split DNS and loopback redirects, adapted from Tako.
PATH=/usr/sbin:/usr/bin:/sbin:/bin
unit=@PRODUCT@-dev-ports.service
service=/etc/systemd/system/$unit
dns=/etc/systemd/resolved.conf.d/@PRODUCT@-dev.conf
crt=/usr/local/share/ca-certificates/@PRODUCT@-dev.crt
for tool in iptables systemctl update-ca-certificates; do command -v "$tool" >/dev/null; done
if [ @ACTION@ = remove ]; then
    cmp -s - "$crt" || { echo 'Different CA owner, leaving system settings intact' >&2; exit 1; }
    systemctl disable --now "$unit"
    rm -f "$dns" "$service" "$crt"
    systemctl daemon-reload
    systemctl restart systemd-resolved
    update-ca-certificates --fresh
    exit
fi
systemctl is-active --quiet systemd-resolved || { echo 'Requires systemd-resolved' >&2; exit 1; }
for file in "$crt" "$service" "$dns"; do
    [ ! -e "$file" ] || { echo "$file already exists" >&2; exit 1; }
done
if grep -qsE '^Domains=.*~test([[:space:]]|$)' /etc/systemd/resolved.conf /etc/systemd/resolved.conf.d/*.conf; then
    echo '.test already configured' >&2; exit 1
fi
mkdir -p /etc/systemd/resolved.conf.d /usr/local/share/ca-certificates
umask 022
cat > "$crt"
cat > "$service" <<'UNIT'
[Unit]
Description=@PRODUCT@ local development forwarding
After=network-pre.target
[Service]
Type=oneshot
RemainAfterExit=yes
ExecStart=iptables -t nat -A OUTPUT -d @IP@ -p tcp --dport 80 -j REDIRECT --to-ports @HTTP@
ExecStart=iptables -t nat -A OUTPUT -d @IP@ -p tcp --dport 443 -j REDIRECT --to-ports @TLS@
ExecStop=-iptables -t nat -D OUTPUT -d @IP@ -p tcp --dport 80 -j REDIRECT --to-ports @HTTP@
ExecStop=-iptables -t nat -D OUTPUT -d @IP@ -p tcp --dport 443 -j REDIRECT --to-ports @TLS@
[Install]
WantedBy=multi-user.target
UNIT
cat > "$dns" <<'DNS'
[Resolve]
DNS=127.0.0.1:@DNS@
Domains=~test
DNS
systemctl daemon-reload
systemctl enable --now "$unit"
systemctl restart systemd-resolved
update-ca-certificates

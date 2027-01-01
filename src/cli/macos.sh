# Split DNS and dedicated loopback alias, adapted from Tako. launchd owns
# the low ports, with an unprivileged system relay per accepted connection.
PATH=/usr/bin:/bin:/usr/sbin:/sbin
label=dev.@PRODUCT@.loopback
dir="/Library/Application Support/$label"
boot="/Library/LaunchDaemons/$label.plist"
crt="$dir/ca.crt"
keychain=/Library/Keychains/System.keychain
if [ @ACTION@ = remove ]; then
    cmp -s - "$crt" || { echo 'Different CA owner, leaving system settings intact' >&2; exit 1; }
    launchctl bootout "system/$label" || true
    for port in 80 443; do
        launchctl bootout "system/$label.$port" || true
    done
    ifconfig lo0 -alias @IP@ || true
    security remove-trusted-cert -d "$crt"
    if grep -q "^# $label$" /etc/resolver/test; then rm -f /etc/resolver/test; fi
    rm -f "$boot" "$dir/80.plist" "$dir/443.plist" "$crt"
    rmdir "$dir"
    exit
fi
for file in /etc/resolver/test "$dir" "$boot"; do
    [ ! -e "$file" ] || { echo "$file already exists" >&2; exit 1; }
done
if ifconfig lo0 | grep -Fq 'inet @IP@ '; then echo 'Loopback alias in use' >&2; exit 1; fi
umask 022
mkdir -p /etc/resolver
mkdir "$dir"
cat > "$crt"
for port in 80 443; do
    target=@HTTP@
    if [ "$port" = 443 ]; then target=@TLS@; fi
    cat > "$dir/$port.plist" <<PLIST
<plist version="1.0"><dict>
<key>Label</key><string>$label.$port</string>
<key>UserName</key><string>nobody</string>
<key>ProgramArguments</key><array><string>/usr/bin/nc</string><string>127.0.0.1</string><string>$target</string></array>
<key>inetdCompatibility</key><dict><key>Wait</key><false/></dict>
<key>Sockets</key><dict><key>Listeners</key><dict>
<key>SockNodeName</key><string>@IP@</string><key>SockServiceName</key><string>$port</string>
<key>SockType</key><string>stream</string>
</dict></dict></dict></plist>
PLIST
done
cat > "$boot" <<PLIST
<plist version="1.0"><dict>
<key>Label</key><string>$label</string><key>RunAtLoad</key><true/>
<key>ProgramArguments</key><array><string>/bin/sh</string><string>-ec</string>
<string>/sbin/ifconfig lo0 alias @IP@ 255.255.255.255
/bin/launchctl bootstrap system '$dir/80.plist'
/bin/launchctl bootstrap system '$dir/443.plist'</string></array>
</dict></plist>
PLIST
printf '# %s\nnameserver 127.0.0.1\nport @DNS@\n' "$label" >/etc/resolver/test
launchctl bootstrap system "$boot"
security add-trusted-cert -d -r trustRoot -p ssl -k "$keychain" "$crt"

# Sourced by the archive and Debian lifecycle checks on disposable CI hosts.
# Run a harmless process under the shipped template, without a tunnel or keys.
active_unit=quantunnel@qt-package-test.service
idle_unit=quantunnel@qt-package-idle.service
override=/run/systemd/system/$active_unit.d
created_override=

prepare_instances() {
    mkdir "$override"
    created_override=yes
    cat >"$override/test.conf" <<'UNIT'
[Service]
Type=simple
WatchdogSec=0
ExecStartPre=
ExecStart=
ExecStart=/bin/sleep infinity
UNIT
    systemctl daemon-reload
    systemctl enable "$active_unit" "$idle_unit"
    systemctl start "$active_unit"
    previous_id=$(systemctl show --property=InvocationID --value "$active_unit")
    [ -n "$previous_id" ] || fail "no instance invocation ID"
}

check_instance_upgrade() {
    systemctl is-active --quiet "$active_unit" || fail "upgrade stopped the instance"
    [ "$(systemctl show --property=InvocationID --value "$active_unit")" != "$previous_id" ] ||
        fail "upgrade did not restart the active instance"
    if systemctl is-active --quiet "$idle_unit"; then
        fail "upgrade started the idle instance"
    fi
}

check_instance_removal() {
    if systemctl is-active --quiet "$active_unit"; then
        fail "instance survived removal"
    fi
    for unit in "$active_unit" "$idle_unit"; do
        [ ! -L "/etc/systemd/system/multi-user.target.wants/$unit" ] ||
            fail "removal left an enablement link for $unit"
    done
}

cleanup_instances() {
    if [ -n "$created_override" ]; then
        systemctl stop "$active_unit" 2>/dev/null || true
        unlink "$override/test.conf"
        rmdir "$override"
        systemctl daemon-reload
    fi
}

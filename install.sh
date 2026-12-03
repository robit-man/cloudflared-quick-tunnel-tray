#!/bin/sh
set -eu

if [ "$(id -u)" -ne 0 ]; then
    echo "Run this installer as root (for example: sudo ./install.sh)" >&2
    exit 1
fi

project_dir=$(CDPATH='' cd -- "$(dirname -- "$0")" && pwd)

if [ -f /usr/lib/systemd/system/cloudflared-quick-tunnel.service ]; then
    echo "Quick Tunnel is managed by apt. Install an updated .deb to upgrade." >&2
    exit 1
fi

for executable in cloudflared /usr/bin/python3 /usr/bin/ssh setpriv systemctl flock runuser getent; do
    if ! command -v "$executable" >/dev/null 2>&1; then
        echo "Missing required executable: $executable" >&2
        exit 1
    fi
done

# Source updates run this installer directly. Resolve new QR dependencies before stopping the broker.
if ! /usr/bin/python3 -I -c 'from qrcode.image.pil import PilImage' 2>/dev/null; then
    echo "Installing Relay QR dependencies…"
    if command -v apt-get >/dev/null 2>&1; then
        if ! env DEBIAN_FRONTEND=noninteractive apt-get install -y --no-install-recommends python3-qrcode python3-pil; then
            apt-get update
            env DEBIAN_FRONTEND=noninteractive apt-get install -y --no-install-recommends python3-qrcode python3-pil
        fi
    elif command -v dnf >/dev/null 2>&1; then
        dnf install -y python3-qrcode python3-pillow
    elif command -v pacman >/dev/null 2>&1; then
        pacman -S --needed --noconfirm python-qrcode python-pillow
    fi
    /usr/bin/python3 -I -c 'from qrcode.image.pil import PilImage' || exit 1
fi

if ! /usr/bin/python3 -I -c 'import Xlib; import gi; gi.require_version("Gst", "1.0"); from gi.repository import Gst; Gst.init(None); assert Gst.ElementFactory.find("pipewiresrc")' 2>/dev/null ||
    ! command -v pactl >/dev/null 2>&1 || ! command -v parec >/dev/null 2>&1 || ! command -v pacat >/dev/null 2>&1 ||
    ! command -v xdotool >/dev/null 2>&1 || ! command -v xclip >/dev/null 2>&1 ||
    ! command -v wl-paste >/dev/null 2>&1; then
    echo "Installing desktop capture dependencies…"
    if command -v apt-get >/dev/null 2>&1; then
        if ! env DEBIAN_FRONTEND=noninteractive apt-get install -y --no-install-recommends python3-xlib xdotool xclip wl-clipboard gir1.2-gstreamer-1.0 gstreamer1.0-plugins-base gstreamer1.0-pipewire pulseaudio-utils; then
            apt-get update
            env DEBIAN_FRONTEND=noninteractive apt-get install -y --no-install-recommends python3-xlib xdotool xclip wl-clipboard gir1.2-gstreamer-1.0 gstreamer1.0-plugins-base gstreamer1.0-pipewire pulseaudio-utils
        fi
    elif command -v dnf >/dev/null 2>&1; then
        dnf install -y python3-xlib xdotool xclip wl-clipboard python3-gstreamer1 gstreamer1-plugins-base pipewire-gstreamer pulseaudio-utils
    elif command -v pacman >/dev/null 2>&1; then
        pacman -S --needed --noconfirm python-xlib xdotool xclip wl-clipboard gst-plugins-base gst-plugin-pipewire libpulse
    fi
fi

/usr/bin/python3 -I - "$project_dir" <<'PY'
import sys
from pathlib import Path

if sys.version_info < (3, 10):
    sys.exit("Python 3.10 or newer is required.")

try:
    from websockets.legacy.server import serve
    from cryptography.hazmat.primitives.asymmetric.x25519 import X25519PrivateKey
except ImportError as exc:
    sys.exit(f"Could not load the system WebSocket and cryptography dependencies ({exc}). Run ./setup.sh to install dependencies.")

try:
    import gi

    for namespace, version in (
        ("Gtk", "3.0"),
        ("Gdk", "3.0"),
        ("AyatanaAppIndicator3", "0.1"),
        ("Notify", "0.7"),
    ):
        gi.require_version(namespace, version)
        __import__("gi.repository", fromlist=[namespace])
except (ImportError, ValueError) as exc:
    sys.exit(f"Could not load GTK or AppIndicator bindings ({exc}). Run ./setup.sh to install dependencies.")

for component in ("daemon", "gateway", "noise", "terminal", "qtty", "qtty_holder", "wssh", "ctl", "indicator", "update", "qr", "relay_settings", "files", "display", "screen", "guac", "audio"):
    path = Path(sys.argv[1], "src", f"cloudflared_quick_tunnel_{component}.py")
    compile(path.read_bytes(), str(path), "exec")
PY


broker=cloudflared-quick-tunnel.service
tray=cloudflared-quick-tunnel-indicator.service
fresh_install=false
if [ ! -e "/etc/systemd/system/$broker" ]; then
    fresh_install=true
fi
exec 9>/run/cloudflared-quick-tunnel-install.lock
flock 9

user_command() {
    command_uid=$1
    shift
    command_user=$(getent passwd "$command_uid" | cut -d: -f1)
    runuser -u "$command_user" -- env \
        XDG_RUNTIME_DIR="/run/user/$command_uid" \
        DBUS_SESSION_BUS_ADDRESS="unix:path=/run/user/$command_uid/bus" "$@"
}

user_ctl() {
    ctl_uid=$1
    shift
    user_command "$ctl_uid" systemctl --user "$@"
}

retire_direct_tray() {
    user_command "$1" /usr/bin/python3 -I - <<'PY'
import os
import select
import signal
import sys
from pathlib import Path

executable = b"/usr/local/bin/cloudflared-quick-tunnel-indicator"

def is_indicator(process):
    try:
        argv = (process / "cmdline").read_bytes().rstrip(b"\0").split(b"\0")
    except (FileNotFoundError, ProcessLookupError, PermissionError):
        return False
    return argv == [executable] or (
        len(argv) == 2 and argv[1] == executable
        and argv[0].rsplit(b"/", 1)[-1].startswith(b"python3")
    )

for process in Path("/proc").iterdir():
    if not process.name.isdecimal() or not is_indicator(process):
        continue
    try:
        if process.stat().st_uid != os.getuid():
            continue
        fd = os.pidfd_open(int(process.name))
    except (FileNotFoundError, ProcessLookupError):
        continue
    try:
        if not is_indicator(process):
            continue
        try:
            signal.pidfd_send_signal(fd, signal.SIGTERM)
        except ProcessLookupError:
            continue
        if not select.select([fd], [], [], 10)[0]:
            sys.exit("The existing tray indicator did not exit")
        print("retired")
    finally:
        os.close(fd)
PY
}

stage=$(mktemp -d /run/cloudflared-quick-tunnel-install.XXXXXX)
manifest=$stage/files
managers=
active_trays=
restart_trays=
broker_was_active=false
broker_enabled_here=false
tray_enabled_here=false
retiring=false
publishing=false

cleanup() {
    result=$?
    trap - EXIT
    if [ "$result" -ne 0 ] && [ "$retiring" = true ]; then
        echo "Installation failed. Restoring the previous service files and startup state." >&2
        if [ "$publishing" = true ]; then
            for uid in $restart_trays; do
                user_ctl "$uid" stop "$tray" || :
            done
            systemctl stop "$broker" || :
            if [ "$broker_enabled_here" = true ]; then
                systemctl disable "$broker" || :
            fi
            if [ "$tray_enabled_here" = true ]; then
                systemctl --global disable "$tray" || :
            fi
            while read -r mode source destination; do
                if [ -e "$stage/old$destination" ] || [ -L "$stage/old$destination" ]; then
                    cp -a --remove-destination -- "$stage/old$destination" "$destination" || :
                else
                    rm -f -- "$destination" || :
                fi
            done < "$manifest"
            systemctl daemon-reload || :
            for uid in $managers; do
                user_ctl "$uid" daemon-reload || :
            done
        fi
        if [ "$broker_was_active" = true ]; then
            systemctl start "$broker" || :
        fi
        for uid in $active_trays; do
            user_ctl "$uid" start "$tray" || :
        done
    fi
    rm -rf -- "$stage"
    exit "$result"
}
trap cleanup EXIT
trap 'exit 129' HUP
trap 'exit 130' INT
trap 'exit 143' TERM

revision=
if [ -f "$project_dir/REVISION" ]; then
    revision=$(cat "$project_dir/REVISION")
elif [ -e "$project_dir/.git" ] && command -v git >/dev/null 2>&1; then
    revision=$(git -C "$project_dir" rev-parse --verify HEAD 2>/dev/null || :)
fi
case "$revision" in
    *[!0-9a-f]*) revision= ;;
esac
if [ "${#revision}" -ne 40 ]; then
    revision=unknown
fi
printf '%s\n' "$revision" > "$stage/revision"

cat > "$manifest" <<'FILES'
0755 src/cloudflared_quick_tunnel_daemon.py /usr/local/libexec/cloudflared-quick-tunnel-daemon
0644 src/cloudflared_quick_tunnel_gateway.py /usr/local/libexec/cloudflared_quick_tunnel_gateway.py
0755 src/cloudflared_quick_tunnel_askpass.py /usr/local/libexec/cloudflared_quick_tunnel_askpass.py
0644 src/cloudflared_quick_tunnel_files.py /usr/local/libexec/cloudflared_quick_tunnel_files.py
0644 src/cloudflared_quick_tunnel_display.py /usr/local/libexec/cloudflared_quick_tunnel_display.py
0644 src/cloudflared_quick_tunnel_audio.py /usr/local/libexec/cloudflared_quick_tunnel_audio.py
0644 src/cloudflared_quick_tunnel_guac.py /usr/local/libexec/cloudflared_quick_tunnel_guac.py
0644 src/cloudflared_quick_tunnel_desktop_session.py /usr/local/libexec/cloudflared_quick_tunnel_desktop_session.py
0644 src/cloudflared_quick_tunnel_wayland.py /usr/local/libexec/cloudflared_quick_tunnel_wayland.py
0755 src/cloudflared_quick_tunnel_screen.py /usr/local/bin/tty-desktop
0644 src/cloudflared_quick_tunnel_terminal.py /usr/local/libexec/cloudflared_quick_tunnel_terminal.py
0644 src/cloudflared_quick_tunnel_noise.py /usr/local/libexec/cloudflared_quick_tunnel_noise.py
0644 src/cloudflared_quick_tunnel_relay.py /usr/local/libexec/cloudflared_quick_tunnel_relay.py
0644 src/cloudflared_quick_tunnel_relay_settings.py /usr/local/libexec/cloudflared_quick_tunnel_relay_settings.py
0644 src/cloudflared_quick_tunnel_qr.py /usr/local/libexec/cloudflared_quick_tunnel_qr.py
0644 src/cloudflared_quick_tunnel_qtty_holder.py /usr/local/libexec/cloudflared_quick_tunnel_qtty_holder.py
0755 src/cloudflared_quick_tunnel_update.py /usr/local/libexec/cloudflared-quick-tunnel-update
0644 revision /usr/local/share/cloudflared-quick-tunnel/revision
0755 src/cloudflared_quick_tunnel_ctl.py /usr/local/bin/cloudflared-quick-tunnelctl
0755 src/cloudflared_quick_tunnel_qtty.py /usr/local/bin/qtty
0644 src/cloudflared_quick_tunnel_vault.py /usr/local/libexec/cloudflared_quick_tunnel_vault.py
0755 src/cloudflared_quick_tunnel_vault_key.py /usr/local/libexec/quick-tunnel-vault-key
0644 src/cloudflared_quick_tunnel_tray_start.py /usr/local/libexec/cloudflared_quick_tunnel_tray_start.py
0755 src/cloudflared_quick_tunnel_wssh.py /usr/local/bin/wssh
0755 src/cloudflared_quick_tunnel_indicator.py /usr/local/bin/cloudflared-quick-tunnel-indicator
0644 systemd/cloudflared-quick-tunnel.service /etc/systemd/system/cloudflared-quick-tunnel.service
0644 systemd/cloudflared-quick-tunnel-update.service /etc/systemd/system/cloudflared-quick-tunnel-update.service
0644 systemd/cloudflared-quick-tunnel-auto-update.service /etc/systemd/system/cloudflared-quick-tunnel-auto-update.service
0644 systemd/cloudflared-quick-tunnel-auto-update.timer /etc/systemd/system/cloudflared-quick-tunnel-auto-update.timer
0644 systemd/cloudflared-quick-tunnel-indicator.service /etc/systemd/user/cloudflared-quick-tunnel-indicator.service
0644 xdg/cloudflared-quick-tunnel-indicator.desktop /usr/share/applications/cloudflared-quick-tunnel-indicator.desktop
FILES

while read -r mode source destination; do
    source_path=$project_dir/$source
    if [ "$source" = revision ]; then
        source_path=$stage/revision
    fi
    install -D -o root -g root -m "$mode" "$source_path" "$stage/new$destination"
    if [ -e "$destination" ] || [ -L "$destination" ]; then
        mkdir -p "$(dirname "$stage/old$destination")"
        cp -a -- "$destination" "$stage/old$destination"
    fi
done < "$manifest"

for bus in /run/user/[0-9]*/bus; do
    [ -S "$bus" ] || continue
    uid=$(basename "$(dirname "$bus")")
    [ "$uid" -ne 0 ] || continue
    state=$(user_ctl "$uid" show --property=ActiveState --value "$tray") || continue
    managers="$managers $uid"
    case "$state" in
        active|activating|reloading)
            active_trays="$active_trays $uid"
            ;;
    esac
done

if systemctl is-active --quiet "$broker"; then
    broker_was_active=true
fi

/usr/bin/python3 -I "$project_dir/src/cloudflared_quick_tunnel_relay_settings.py"

retiring=true
for uid in $managers; do
    state=$(user_ctl "$uid" show --property=LoadState --value "$tray")
    if [ "$state" != not-found ]; then
        user_ctl "$uid" stop "$tray"
    fi
    # Older desktop launchers could run the tray directly outside its service.
    retired=$(retire_direct_tray "$uid")
    case " $active_trays " in
        *" $uid "*) restart_trays="$restart_trays $uid" ;;
        *)
            if [ -n "$retired" ]; then
                active_trays="$active_trays $uid"
                restart_trays="$restart_trays $uid"
            fi
            ;;
    esac
done
if [ "$(systemctl show --property=LoadState --value "$broker")" != not-found ]; then
    systemctl stop "$broker"
fi

# Automatic updates start enabled on a first install. Later installs keep
# whatever the administrator chose.
auto_update_timer=cloudflared-quick-tunnel-auto-update.timer
auto_update_new=false
if [ ! -e "/etc/systemd/system/$auto_update_timer" ]; then
    auto_update_new=true
fi

publishing=true
while read -r mode source destination; do
    install -D -o root -g root -m "$mode" "$stage/new$destination" "$destination"
done < "$manifest"

systemctl daemon-reload
systemctl start "$broker"
for _attempt in 1 2 3 4 5 6 7 8 9 10; do
    if /usr/local/bin/cloudflared-quick-tunnelctl ping >/dev/null 2>&1; then
        break
    fi
    sleep .2
done
/usr/local/bin/cloudflared-quick-tunnelctl ping >/dev/null

if ! systemctl is-enabled --quiet "$broker"; then
    broker_enabled_here=true
fi
if ! systemctl --global is-enabled --quiet "$tray"; then
    tray_enabled_here=true
fi
systemctl enable "$broker"
systemctl --global enable "$tray"
if [ "$auto_update_new" = true ]; then
    systemctl enable --now "$auto_update_timer"
fi
for uid in $managers; do
    user_ctl "$uid" daemon-reload
done
for uid in $restart_trays; do
    user_ctl "$uid" start "$tray"
done
if [ "$fresh_install" = true ]; then
    /usr/bin/python3 -I /usr/local/libexec/cloudflared_quick_tunnel_tray_start.py start
fi

echo "Installed Quick Tunnel broker and per-user tray indicator."

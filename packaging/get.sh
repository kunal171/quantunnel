#!/bin/sh
# Installs Quantunnel on this computer: finds out what system this is, takes
# the file for it from the release, checks it, and installs it.
#
#   curl -fsSL https://github.com/kunal171/quantunnel/releases/latest/download/get.sh | sudo sh
#
# or, to read it first:
#
#   curl -fsSLO https://github.com/kunal171/quantunnel/releases/latest/download/get.sh
#   sudo sh get.sh
#
# Options, after `sh -s --` when the script comes through a pipe:
#
#   --command-only   the command and the services without the desktop
#                    application, whatever the system: what a server needs.
#                    Without it the application comes too where there is a
#                    package of it for this system: Debian and Ubuntu, and
#                    RPM systems that have a desktop.
#   --version X.Y.Z  that release instead of the one this script came with
#   --from DIRECTORY take the files from a directory instead of downloading

set -eu

# The release this copy of the script installs. Filled in when a release is
# made; the copy in the source tree has none.
VERSION=""
RELEASES="https://github.com/kunal171/quantunnel/releases/download"

WORK=

say() { echo "$*"; }
die() {
    echo "error: $*" >&2
    exit 1
}

cleanup() {
    [ -z "$WORK" ] || rm -rf "$WORK"
}

usage() {
    cat <<'USAGE'
usage: get.sh [--command-only] [--version X.Y.Z] [--from DIRECTORY]

Installs Quantunnel: the package for this system where there is one, and
the statically linked command with its installer everywhere else.

  --command-only   leave the desktop application out, whatever the system
  --version X.Y.Z  install that release
  --from DIRECTORY take the release's files from a directory, not the network
USAGE
}

has() { command -v "$1" >/dev/null 2>&1; }

# The C library the Debian package was built against, or a newer one.
libc_is_new_enough() {
    version="$(dpkg-query -W -f='${Version}' libc6 2>/dev/null)" || return 1
    [ -n "$version" ] && dpkg --compare-versions "$version" ge 2.35
}

# The same for the application's RPM package. The command's needs no C
# library at all.
rpm_libc_is_new_enough() {
    version="$(rpm -q --queryformat '%{VERSION}' glibc 2>/dev/null)" || return 1
    [ -n "$version" ] && [ "$(printf '%s\n%s\n' 2.35 "$version" | sort -V | head -n 1)" = 2.35 ]
}

# Whether a person can log in to a graphical session here: whether any is
# listed for the screen that asks who is logging in. The directories alone
# say nothing; Fedora has them on a server too.
has_desktop() {
    for session in /usr/share/wayland-sessions/*.desktop /usr/share/xsessions/*.desktop; do
        [ ! -f "$session" ] || return 0
    done
    return 1
}

# Which of the release's files suit this system: deb, rpm, rpm with the
# application's beside it, or archive.
choose() {
    if [ -n "$COMMAND_ONLY" ]; then
        echo archive
    elif [ -f /etc/debian_version ] && has dpkg && has apt-get; then
        if libc_is_new_enough; then echo deb; else echo archive; fi
    elif has rpm && { has dnf || has yum || has microdnf; }; then
        if has_desktop && rpm_libc_is_new_enough; then echo rpm-app; else echo rpm; fi
    else
        echo archive
    fi
}

# download <address> <to>: with whichever of curl and wget is here. Neither
# waits long for an address that does not answer: BusyBox's wget tries one
# address only, and would otherwise sit there for minutes.
download() {
    if has curl; then
        curl -fsSL --proto '=https' --tlsv1.2 --connect-timeout 20 -o "$2" "$1" </dev/null
    else
        wget -q -T 20 -O "$2" "$1" </dev/null
    fi
}

# fetch <file>: puts the release's file of that name into $WORK.
fetch() {
    if [ -n "$FROM" ]; then
        [ -f "$FROM/$1" ] || die "$FROM/$1 is not there"
        cp "$FROM/$1" "$WORK/$1"
        return
    fi
    # A connection that fails once often works the next time.
    for attempt in 1 2 3; do
        if download "$RELEASES/v$VERSION/$1" "$WORK/$1" 2>"$WORK/error"; then
            return
        fi
        [ "$attempt" = 3 ] || sleep 2
    done
    cat "$WORK/error" >&2
    die "could not download $RELEASES/v$VERSION/$1"
}

# verify <file>: against the checksum published beside it.
verify() {
    if has sha256sum; then
        (cd "$WORK" && sha256sum -c "$1.sha256" >/dev/null 2>&1 </dev/null)
    else
        (cd "$WORK" && shasum -a 256 -c "$1.sha256" >/dev/null 2>&1 </dev/null)
    fi || die "$1 does not match its checksum; nothing was installed"
}

install_deb() {
    # The package's directory has to be readable by the user apt downloads as.
    chmod 0755 "$WORK"
    export DEBIAN_FRONTEND=noninteractive
    if ! apt-get install -y "$WORK/$1" </dev/null >"$WORK/log" 2>&1; then
        # A system that has never fetched its package lists cannot find
        # what the package needs.
        apt-get update </dev/null >>"$WORK/log" 2>&1 || true
        apt-get install -y "$WORK/$1" </dev/null >>"$WORK/log" 2>&1 || {
            cat "$WORK/log" >&2
            die "apt could not install the package"
        }
    fi
}

install_rpm() {
    if has dnf; then
        tool=dnf
    elif has yum; then
        tool=yum
    else
        tool=microdnf
    fi
    # One package, or the command's and the application's together.
    "$tool" install -y "$WORK/$1" ${2:+"$WORK/$2"} </dev/null >"$WORK/log" 2>&1 || {
        cat "$WORK/log" >&2
        die "$tool could not install the package"
    }
}

install_archive() {
    has tar || die "this needs tar"
    tar -xzf "$WORK/$1" -C "$WORK" </dev/null || die "could not unpack $1"
    "$WORK/${1%.tar.gz}/install.sh" </dev/null
}

main() {
    COMMAND_ONLY=
    FROM=
    while [ $# -gt 0 ]; do
        case "$1" in
            --command-only) COMMAND_ONLY=yes ;;
            --version)
                [ $# -ge 2 ] || die "--version needs a version, such as 0.17.0"
                VERSION="${2#v}"
                shift
                ;;
            --from)
                [ $# -ge 2 ] || die "--from needs a directory"
                FROM="$2"
                shift
                ;;
            -h | --help)
                usage
                exit 0
                ;;
            *)
                usage >&2
                exit 2
                ;;
        esac
        shift
    done

    [ "$(uname -s)" = Linux ] || die "Quantunnel runs on Linux; this is $(uname -s)"
    case "$(uname -m)" in
        x86_64 | amd64)
            machine=x86_64
            debian=amd64
            ;;
        aarch64 | arm64)
            machine=aarch64
            debian=arm64
            ;;
        *) die "there is no Quantunnel for this processor ($(uname -m)); it is built for x86_64 and aarch64" ;;
    esac

    [ -n "$VERSION" ] ||
        die "this copy of the script is not from a release; say which to install with --version"
    case "$VERSION" in
        *[!0-9.]* | "") die "'$VERSION' is not a version; one looks like 0.17.0" ;;
    esac
    [ -z "$FROM" ] || [ -d "$FROM" ] || die "$FROM is not a directory"

    [ "$(id -u)" -eq 0 ] || die "installing needs root; run this with sudo"

    [ -n "$FROM" ] || has curl || has wget || die "this needs curl or wget to download with"
    has sha256sum || has shasum || die "this needs sha256sum to check what it downloads"

    kind="$(choose)"
    app=
    case "$kind" in
        deb) file="quantunnel_${VERSION}_${debian}.deb" ;;
        rpm) file="quantunnel-${VERSION}-1.${machine}.rpm" ;;
        rpm-app)
            file="quantunnel-${VERSION}-1.${machine}.rpm"
            app="quantunnel-app-${VERSION}-1.${machine}.rpm"
            ;;
        archive) file="quantunnel-${VERSION}-${machine}-unknown-linux-musl.tar.gz" ;;
    esac

    WORK="$(mktemp -d)"
    trap cleanup EXIT
    trap 'exit 1' INT TERM

    if [ -n "$FROM" ]; then
        say "Taking $file from $FROM"
    else
        say "Downloading $file"
    fi
    fetch "$file"
    fetch "$file.sha256"
    verify "$file"
    if [ -n "$app" ]; then
        [ -n "$FROM" ] || say "Downloading $app"
        fetch "$app"
        fetch "$app.sha256"
        verify "$app"
    fi

    case "$kind" in
        deb)
            say "Installing the Debian package"
            install_deb "$file"
            ;;
        rpm)
            say "Installing the RPM package"
            install_rpm "$file"
            ;;
        rpm-app)
            say "Installing the RPM packages: the command and the desktop application"
            install_rpm "$file" "$app"
            ;;
        archive)
            say "Installing the command and its services"
            install_archive "$file"
            ;;
    esac

    # The installer in the archive puts the command in /usr/local/bin, which
    # some systems leave out of root's PATH.
    command=quantunnel
    has quantunnel || command=/usr/local/bin/quantunnel
    installed="$("$command" --version </dev/null)" ||
        die "the installation finished, but the quantunnel command does not run"
    say
    say "$installed is installed."
    say "To make this machine a server:  sudo $command server setup <name>"
    say "To connect it to one:           $command net join <invite-file>"
}

# Nothing runs until the whole script has arrived.
main "$@"

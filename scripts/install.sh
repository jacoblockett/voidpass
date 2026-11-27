#!/bin/sh
set -eu

REPO="jacoblockett/voidpass"
BIN_NAME="vp"

die() {
	printf 'Error: %s\n' "$*" >&2
	exit 1
}

need_cmd() {
	command -v "$1" >/dev/null 2>&1 || die "Required command not found: $1"
}

usage() {
	cat <<EOF
Install VoidPass (${BIN_NAME}) from GitHub Releases.

Usage:
  curl -fsSL https://github.com/${REPO}/releases/latest/download/install.sh | sh
  curl -fsSL https://github.com/${REPO}/releases/latest/download/install.sh | sh -s -- --version v1.0.0

Environment variables:
  VP_VERSION      Release version to install (default: latest)
  VP_INSTALL_DIR  Destination directory (default: \$HOME/.local/bin)
EOF
}

main() {
	version="${VP_VERSION:-}"

	while [ "$#" -gt 0 ]; do
		case "$1" in
			-v|--version)
				[ "$#" -ge 2 ] || die "Missing value for $1"
				version="$2"
				shift 2
				;;
			--version=*)
				version="${1#*=}"
				shift
				;;
			-h|--help)
				usage
				exit 0
				;;
			*)
				die "Unknown argument: $1"
				;;
		esac
	done

	need_cmd curl
	need_cmd tar
	need_cmd mktemp
	need_cmd awk

	raw_os=$(uname -s)
	case "$raw_os" in
		Linux)  os="linux" ;;
		Darwin) os="darwin" ;;
		*)      die "Unsupported operating system: $raw_os" ;;
	esac

	raw_arch=$(uname -m)
	case "$raw_arch" in
		x86_64|amd64)  arch="amd64" ;;
		aarch64|arm64) arch="arm64" ;;
		*)             die "Unsupported architecture: $raw_arch" ;;
	esac

	if [ -n "$version" ]; then
		case "$version" in
			v*) tag="$version" ;;
			*)  tag="v$version" ;;
		esac
	else
		latest_url="https://github.com/${REPO}/releases/latest"
		effective_url=$(curl -fsSL -o /dev/null -w '%{url_effective}' "$latest_url") \
			|| die "Failed to resolve latest release from $latest_url"
		tag="${effective_url##*/}"
		case "$tag" in
			v[0-9]*) ;;
			*) die "Could not determine latest release tag from $effective_url" ;;
		esac
	fi

	ver="${tag#v}"
	archive="${BIN_NAME}_${ver}_${os}_${arch}.tar.gz"
	base_url="https://github.com/${REPO}/releases/download/${tag}"

	tmpdir=$(mktemp -d)
	trap 'rm -rf "$tmpdir"' EXIT INT TERM

	printf 'Downloading VoidPass %s (%s/%s)...\n' "$tag" "$os" "$arch"
	curl -fsSL -o "$tmpdir/$archive" "$base_url/$archive" \
		|| die "Failed to download $base_url/$archive"
	curl -fsSL -o "$tmpdir/checksums.txt" "$base_url/checksums.txt" \
		|| die "Failed to download $base_url/checksums.txt"

	expected=$(awk -v f="$archive" '$2 == f { print $1; exit }' "$tmpdir/checksums.txt")
	[ -n "$expected" ] || die "Checksum entry not found for $archive in checksums.txt"

	if command -v sha256sum >/dev/null 2>&1; then
		actual=$(sha256sum "$tmpdir/$archive" | awk '{ print $1 }')
	elif command -v shasum >/dev/null 2>&1; then
		actual=$(shasum -a 256 "$tmpdir/$archive" | awk '{ print $1 }')
	else
		die "Neither sha256sum nor shasum is installed; cannot verify checksum."
	fi

	if [ "$actual" != "$expected" ]; then
		die "Checksum mismatch for $archive (expected $expected, got $actual)"
	fi

	tar -xzf "$tmpdir/$archive" -C "$tmpdir"
	[ -f "$tmpdir/$BIN_NAME" ] || die "Archive $archive did not contain $BIN_NAME"

	install_dir="${VP_INSTALL_DIR:-$HOME/.local/bin}"
	mkdir -p "$install_dir"
	chmod 755 "$tmpdir/$BIN_NAME"
	mv -f "$tmpdir/$BIN_NAME" "$install_dir/$BIN_NAME"

	printf 'Installed VoidPass %s to %s/%s\n' "$tag" "$install_dir" "$BIN_NAME"

	case ":${PATH:-}:" in
		*":$install_dir:"*) ;;
		*)
			shell_name=$(basename "${SHELL:-sh}")
			case "$shell_name" in
				zsh)  profile="~/.zshrc" ;;
				bash) profile="~/.bashrc" ;;
				*)    profile="~/.profile" ;;
			esac
			printf '\n%s is not in your PATH.\n' "$install_dir"
			printf 'Add it to %s:\n' "$profile"
			printf '  export PATH="%s:$PATH"\n' "$install_dir"
			;;
	esac
}

main "$@"

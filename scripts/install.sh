#!/bin/sh
set -eu

BIN_NAME="vp"

die() {
	printf 'Error: %s\n' "$*" >&2
	exit 1
}

main() {
	script_dir=$(CDPATH= cd -- "$(dirname -- "$0")" && pwd)
	src="$script_dir/$BIN_NAME"
	[ -f "$src" ] || die "$BIN_NAME not found next to install.sh. Extract the archive first."

	install_dir="${VP_INSTALL_DIR:-$HOME/.local/bin}"
	mkdir -p "$install_dir"

	tmp="$install_dir/$BIN_NAME.tmp.$$"
	cp "$src" "$tmp"
	chmod 755 "$tmp"
	mv -f "$tmp" "$install_dir/$BIN_NAME"

	if [ "$(uname -s)" = "Darwin" ] && command -v xattr >/dev/null 2>&1; then
		xattr -d com.apple.quarantine "$install_dir/$BIN_NAME" 2>/dev/null || true
	fi

	printf 'Installed VoidPass to %s/%s\n' "$install_dir" "$BIN_NAME"

	case ":${PATH:-}:" in
		*":$install_dir:"*)
			printf 'Run: %s\n' "$BIN_NAME"
			;;
		*)
			shell_name=$(basename "${SHELL:-sh}")
			case "$shell_name" in
				zsh)  rc_file="$HOME/.zshrc" ;;
				bash) rc_file="$HOME/.bashrc" ;;
				*)    rc_file="$HOME/.profile" ;;
			esac
			export_line="export PATH=\"$install_dir:\$PATH\""
			if [ ! -f "$rc_file" ] || ! grep -Fq "$install_dir" "$rc_file"; then
				printf '\n%s\n' "$export_line" >> "$rc_file"
				printf 'Added %s to %s\n' "$install_dir" "$rc_file"
			fi
			printf 'Open a new terminal and run: %s\n' "$BIN_NAME"
			;;
	esac
}

main "$@"

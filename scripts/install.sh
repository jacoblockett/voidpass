#!/bin/sh
set -eu

BIN_NAME="vp"

die() {
	printf 'Error: %s\n' "$*" >&2
	exit 1
}

has_path_entry() {
	file="$1"
	dir="$2"
	is_default="$3"
	[ -f "$file" ] || return 1
	awk -v dir="$dir" -v is_default="$is_default" '
		/^[[:space:]]*#/ { next }
		/PATH/ || /fish_add_path/ {
			if (index($0, dir) > 0) { found = 1; exit }
			if (is_default == "1" && (index($0, "$HOME/.local/bin") > 0 || index($0, "${HOME}/.local/bin") > 0)) { found = 1; exit }
		}
		END { exit (found ? 0 : 1) }
	' "$file"
}

append_posix_path() {
	file="$1"
	dir="$2"
	is_default="$3"
	if has_path_entry "$file" "$dir" "$is_default"; then
		return 0
	fi
	printf '\nexport PATH="%s:$PATH"\n' "$dir" >> "$file"
	printf 'Added %s to %s\n' "$dir" "$file"
}

append_fish_path() {
	file="$1"
	dir="$2"
	is_default="$3"
	if has_path_entry "$file" "$dir" "$is_default"; then
		return 0
	fi
	mkdir -p "$(dirname -- "$file")"
	printf '\nfish_add_path "%s"\n' "$dir" >> "$file"
	printf 'Added %s to %s\n' "$dir" "$file"
}

main() {
	script_dir=$(CDPATH= cd -- "$(dirname -- "$0")" && pwd)
	src="$script_dir/$BIN_NAME"
	[ -f "$src" ] || die "$BIN_NAME not found next to install.sh. Extract the archive first."

	default_dir="$HOME/.local/bin"
	install_dir="${VP_INSTALL_DIR:-$default_dir}"
	is_default="0"
	if [ "$install_dir" = "$default_dir" ]; then
		is_default="1"
	fi

	mkdir -p "$install_dir"

	tmp="$install_dir/$BIN_NAME.tmp.$$"
	cp "$src" "$tmp"
	chmod 755 "$tmp"
	mv -f "$tmp" "$install_dir/$BIN_NAME"

	os_name=$(uname -s)
	if [ "$os_name" = "Darwin" ] && command -v xattr >/dev/null 2>&1; then
		xattr -d com.apple.quarantine "$install_dir/$BIN_NAME" 2>/dev/null || true
	fi

	printf 'Installed VoidPass to %s/%s\n' "$install_dir" "$BIN_NAME"

	case ":${PATH:-}:" in
		*":$install_dir:"*)
			printf 'Run: %s\n' "$BIN_NAME"
			;;
		*)
			shell_name=$(basename "${SHELL:-sh}")
			fish_rc="$HOME/.config/fish/config.fish"

			case "$shell_name" in
				zsh)
					primary_rc="$HOME/.zshrc"
					reload_cmd="source $primary_rc"
					;;
				bash)
					if [ "$os_name" = "Darwin" ]; then
						primary_rc="$HOME/.bash_profile"
					else
						primary_rc="$HOME/.bashrc"
					fi
					reload_cmd="source $primary_rc"
					;;
				fish)
					primary_rc="$fish_rc"
					reload_cmd="source $primary_rc"
					;;
				*)
					primary_rc="$HOME/.profile"
					reload_cmd=". $primary_rc"
					;;
			esac

			for rc in "$HOME/.zshrc" "$HOME/.bashrc" "$HOME/.bash_profile" "$HOME/.profile"; do
				if [ -f "$rc" ]; then
					append_posix_path "$rc" "$install_dir" "$is_default"
				fi
			done

			if [ "$shell_name" = "fish" ] || [ -f "$fish_rc" ] || command -v fish >/dev/null 2>&1; then
				append_fish_path "$fish_rc" "$install_dir" "$is_default"
				if command -v fish >/dev/null 2>&1; then
					VP_FISH_DIR="$install_dir" fish -c 'fish_add_path "$VP_FISH_DIR"' 2>/dev/null || true
				fi
			fi

			if [ "$shell_name" != "fish" ]; then
				append_posix_path "$primary_rc" "$install_dir" "$is_default"
			fi

			printf 'Open a new terminal and run: %s\n' "$BIN_NAME"
			printf 'Or reload this terminal now: %s\n' "$reload_cmd"
			;;
	esac
}

main "$@"

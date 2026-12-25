#!/usr/bin/env bash
# MK MG: installation with one command, no parameters. Everything is asked in a menu.
#
#   bash <(curl -fsSL https://raw.githubusercontent.com/MerlKoryAmber/MKMG/main/install.sh)
#
# or, in a copy of the repository: bash install.sh
# The same command later opens the menu of the installed gateway: update, settings, administrator, state, removal.
set -euo pipefail

REPO="${MKMG_REPO:-https://github.com/MerlKoryAmber/MKMG}"
BRANCH="${MKMG_BRANCH:-main}"

[[ $EUID -eq 0 ]] || { echo "Запустите от root / Run as root:  sudo -i" >&2; exit 1; }

main() {
  local here="" src="" rc=0
  tmp=""
  trap '[[ -z "$tmp" ]] || rm -rf "$tmp"' EXIT
  trap 'exit 130' INT; trap 'exit 143' TERM; trap 'exit 129' HUP
  [[ -n "${BASH_SOURCE[0]:-}" && -f "${BASH_SOURCE[0]}" ]] && here="$(cd "$(dirname "${BASH_SOURCE[0]}")" && pwd)"
  if [[ -n "$here" && -f "$here/scripts/install.sh" && -f "$here/pyproject.toml" ]]; then
    src="$here"
  else  # started by a link: the rest is downloaded next
    tmp="$(mktemp -d /var/tmp/mkmg-install.XXXXXX)"
    echo "Скачиваю MK MG / Downloading MK MG ..."
    if ! curl -fsSL --retry 3 --max-time 300 "$REPO/archive/refs/heads/$BRANCH.tar.gz" -o "$tmp/src.tgz" \
        || ! tar xzf "$tmp/src.tgz" -C "$tmp" --strip-components=1 || [[ ! -f "$tmp/scripts/install.sh" ]]; then
      echo "Не удалось скачать $REPO ($BRANCH): проверьте интернет на сервере / Download failed" >&2
      exit 1
    fi
    src="$tmp"
  fi
  # "curl ... | bash": the questions are read from the terminal, not from the script
  if [[ ! -t 0 ]] && { : < /dev/tty; } 2>/dev/null; then
    bash "$src/scripts/install.sh" "$@" < /dev/tty || rc=$?
  else
    bash "$src/scripts/install.sh" "$@" || rc=$?
  fi
  exit "$rc"
}

main "$@"

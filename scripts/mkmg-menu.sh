#!/usr/bin/env bash
# MK MG: the menu of the installed gateway, `mkmg` without parameters. install.sh puts it into /opt/mkmg/menu
# together with install-menu.sh, uninstall.sh and get.sh (install.sh of the repository, it downloads an update).
#   mkmg                  the menu
#   mkmg update | status | restart | logs | password | uninstall    one thing of it at once
#   mkmg COMMAND ...      any other command: see mkmg --help
set -euo pipefail
[[ $EUID -eq 0 ]] || { echo "Нужны права root / Root is needed:  sudo mkmg" >&2; exit 1; }
HERE="$(cd "$(dirname "${BASH_SOURCE[0]}")" && pwd)"
# shellcheck source=scripts/install-menu.sh
source "$HERE/install-menu.sh"
UI_OUT=1
UI="$(cat "$LANG_FILE" 2>/dev/null || true)"; [[ "$UI" == ru ]] || UI=en
cd /
case "${1:-menu}" in
  menu) trap gone INT; UPDATE=1; installed_menu; trap - INT; exec bash "$HERE/get.sh" --update ;;
  update) exec bash "$HERE/get.sh" --update ;;
  status) state ;;
  restart) restart_services ;;
  logs) logs ;;
  password) administrator ;;
  uninstall) remove ;;
  *) echo "unknown: $1" >&2; exit 2 ;;
esac

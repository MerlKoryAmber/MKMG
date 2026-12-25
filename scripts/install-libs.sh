# MK MG: the program with its Python libraries in a release directory of its own. Sourced by install.sh.
# A first installation takes the checked list of the package (exact versions and checksums). An update takes the
# newest versions the package allows, so security fixes come without a new version of the gateway. They are tried
# before the switch: when they do not fit, the gateway keeps the libraries it has, or gets the checked list.
# shellcheck shell=bash

HELD="$PREFIX/libs-held"  # package and set of libraries that were being started: still there = they did not start
TRY=""                    # the same line for the set of this update; install.sh writes it down right before the switch
LIB_RU="" LIB_EN=""       # a line about the libraries for the end of the menu
lib_note() { LIB_RU="$1"; LIB_EN="$2"; log "$2"; }

libs_of() { "$1/venv/bin/pip" freeze --disable-pip-version-check 2>/dev/null | grep -v '^mkmg ' | LC_ALL=C sort; }

wheel_of() { cat "$1/.wheel.sha256" 2>/dev/null || true; }

try_program() {  # every module loads with these libraries; nothing is started or written
  "$1/venv/bin/python" -I - <<'PY'
import importlib, pkgutil
import gw
for m in pkgutil.walk_packages(gw.__path__, "gw."):
    if not m.name.startswith("gw.migrations") and not m.name.endswith("__main__"):
        importlib.import_module(m.name)
PY
}

listed_release() {  # exact versions with checksums, from the package itself: a file replaced on the way is refused
  REL="$PREFIX/releases/$VERSION-${WHEEL_SHA:0:12}"
  # A half-built dir (interrupted install) has no marker, it is written last: such a dir is built again.
  if [[ "$(wheel_of "$REL")" == "$WHEEL_SHA" && -x "$REL/venv/bin/mkmg" ]]; then return 0; fi
  log "release $(basename "$REL"), libraries from the checked list"
  rm -rf "$REL"
  python3 -m venv "$REL/venv"
  # pyspf and dkimpy are published as source only; the tools that build them are checked the same way.
  "$REL/venv/bin/python" - "$WHEEL" "$REL/locks" <<'PY'
import pathlib, sys, zipfile
out = pathlib.Path(sys.argv[2]); out.mkdir()
with zipfile.ZipFile(sys.argv[1]) as z:
    for name in ("build.txt", "run.txt"):
        try:
            (out / name).write_bytes(z.read(f"gw/locks/{name}"))
        except KeyError:
            sys.exit(f"no list of checked libraries in {sys.argv[1]}: this package is too old for this installer")
PY
  # no cache: it may hold a library built earlier with tools nobody checked
  local pip=("$REL/venv/bin/pip" install -q --no-cache-dir --disable-pip-version-check)
  "${pip[@]}" --only-binary :all: --require-hashes -r "$REL/locks/build.txt"
  "${pip[@]}" --only-binary :all: --no-binary pyspf,dkimpy --no-build-isolation --use-pep517 --require-hashes -r "$REL/locks/run.txt"
  "$REL/venv/bin/pip" uninstall -q -y --disable-pip-version-check -r "$REL/locks/build.txt"  # not needed any more
  "${pip[@]}" --no-deps --no-index "$WHEEL"
  "$REL/venv/bin/pip" check >/dev/null || { "$REL/venv/bin/pip" check >&2; exit 1; }
  echo "$WHEEL_SHA" > "$REL/.wheel.sha256"
}

build_fresh() {  # directory: the package with the newest libraries it allows. Called in a condition: no errexit here
  python3 -m venv "$1/venv" \
    && "$1/venv/bin/pip" install -q --no-cache-dir --disable-pip-version-check --only-binary :all: --no-binary pyspf,dkimpy --use-pep517 "$WHEEL" \
    && "$1/venv/bin/pip" check && try_program "$1" && echo "$WHEEL_SHA" > "$1/.wheel.sha256"
}

fresh_release() {  # an update of the gateway that runs
  local cur dir same=0 changed set
  cur="$(readlink "$PREFIX/current")"
  if [[ "$(wheel_of "$cur")" == "$WHEEL_SHA" ]]; then same=1; fi
  dir="$PREFIX/releases/$VERSION-${WHEEL_SHA:0:12}-$(date -u +%Y%m%d%H%M%S)"
  log "release $(basename "$dir"), the newest libraries"
  if ! build_fresh "$dir"; then
    rm -rf "$dir"
    if ((same)); then
      REL="$cur"
      lib_note "Библиотеки не обновлены: новые не загрузились или не подошли. Шлюз работает на прежних." \
               "The libraries are not updated: the new ones did not load or do not fit. The gateway keeps those it has."
    else
      listed_release
      lib_note "Библиотеки — из проверенного списка: самые новые не подошли." \
               "The libraries are from the checked list: the newest ones do not fit."
    fi
    return 0
  fi
  set="$WHEEL_SHA $(libs_of "$dir" | sha256sum | cut -c1-16)"
  if [[ "$(cat "$HELD" 2>/dev/null || true)" == "$set" ]]; then  # the very same ones: not again, until newer ones appear
    rm -rf "$dir"
    if ((same)); then
      REL="$cur"
      lib_note "Библиотеки не обновлены: с самыми новыми шлюз в прошлый раз не запустился. Он работает на прежних." \
               "The libraries are not updated: the gateway did not start with the newest ones last time. It keeps those it has."
    else
      listed_release
      lib_note "Библиотеки — из проверенного списка: с самыми новыми шлюз в прошлый раз не запустился." \
               "The libraries are from the checked list: the gateway did not start with the newest ones last time."
    fi
    return 0
  fi
  changed="$(LC_ALL=C comm -13 <(libs_of "$cur") <(libs_of "$dir"))"
  if [[ -z "$changed" ]]; then lib_note "Библиотеки уже самые новые." "The libraries are the newest already."
  else
    log "new libraries: $(tr '\n' ' ' <<<"$changed")"
    lib_note "Обновлено библиотек: $(wc -l <<<"$changed")." "Libraries updated: $(wc -l <<<"$changed")."
  fi
  if ((same)) && [[ -z "$changed" ]]; then rm -rf "$dir"; REL="$cur"; return 0; fi
  REL="$dir"; TRY="$set"
}

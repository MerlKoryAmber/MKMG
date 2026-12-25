# MK MG: the questions and the menu of install.sh. Sourced by it when it is started in a terminal without
# parameters; changes nothing by itself until the answers are confirmed.
# shellcheck shell=bash

UI=ru
MKMG=/opt/mkmg/current/venv/bin/mkmg
SINK_HOP="[127.0.0.1]:2526"
UNFINISHED=/etc/mkmg/first-install  # from the answers of a first installation to its end
# answers; empty: not asked or left for the console
A_HOST="" A_DOMAINS="" A_NEXT="" A_AD="" A_DC="" A_BASE="" A_BIND="" A_ADPW="" A_ADMIN="" A_PW="" A_LAB=0
UPDATE=0 PUT_BAD=0 AD_OK=""

t() { if [[ "$UI" == ru ]]; then printf '%s' "$1"; else printf '%s' "$2"; fi; }
say() { t "$1" "$2"; echo; }
hint() { printf '  \033[2m%s\033[0m\n' "$(t "$1" "$2")"; }
wrong() { printf '  \033[31m%s\033[0m\n' "$(t "$1" "$2")"; }
title() { printf '\n\033[1m%s\033[0m\n' "$(t "$1" "$2")"; }
gone() { echo; say "Прервано, ничего больше не изменено." "Stopped, nothing more is changed."; exit 130; }

ask() {  # variable, default, question ru, question en
  local got
  printf '%s%s: ' "$(t "$3" "$4")" "${2:+ [$2]}"
  IFS= read -r got || gone
  got="${got#"${got%%[![:space:]]*}"}"; got="${got%"${got##*[![:space:]]}"}"
  printf -v "$1" '%s' "${got:-$2}"
}

yes_no() {  # default (y|n), question ru, question en
  local got def; def="$(t "$([[ $1 == y ]] && echo "Д/н" || echo "д/Н")" "$([[ $1 == y ]] && echo "Y/n" || echo "y/N")")"
  while :; do
    printf '%s [%s]: ' "$(t "$2" "$3")" "$def"
    IFS= read -r got || gone
    case "${got:-$1}" in
      y|Y|yes|д|Д|да|Да|ДА) return 0 ;;
      n|N|no|н|Н|нет|Нет|НЕТ) return 1 ;;
    esac
    wrong "Ответьте «да» или «нет»." "Answer yes or no."
  done
}

choose() {  # variable, highest number, default
  local got
  while :; do
    printf '%s [%s]: ' "$(t "Номер" "Number")" "$3"
    IFS= read -r got || gone
    got="${got:-$3}"
    if [[ "$got" =~ ^[0-9]$ ]] && ((got <= $2)); then printf -v "$1" '%s' "$got"; return; fi
    wrong "Введите число от 0 до $2." "Enter a number from 0 to $2."
  done
}

new_password() {  # variable, for whom ru, en
  local one two
  while :; do
    printf '%s: ' "$(t "Пароль $2, не короче 12 символов" "Password $3, at least 12 characters")"
    IFS= read -rs one || gone; echo
    if ((${#one} < 12)); then wrong "Слишком короткий." "Too short."; continue; fi
    printf '%s: ' "$(t "Ещё раз" "Once more")"
    IFS= read -rs two || gone; echo
    [[ "$one" == "$two" ]] && break
    wrong "Пароли не совпали." "The passwords differ."
  done
  printf -v "$1" '%s' "$one"
}

_NAME='[A-Za-z0-9]([A-Za-z0-9-]{0,61}[A-Za-z0-9])?'
is_fqdn() { [[ "$1" =~ ^($_NAME\.)+$_NAME$ && ${#1} -le 253 ]]; }

hop() {  # host, host:port, [host]:port → [host]:port as the gateway keeps it; empty output: not good
  local h="$1" p=25
  if [[ "$h" =~ ^\[([^]]+)\](:([0-9]+))?$ ]]; then h="${BASH_REMATCH[1]}"; p="${BASH_REMATCH[3]:-25}"
  elif [[ "$h" =~ ^([^:]+):([0-9]+)$ ]]; then h="${BASH_REMATCH[1]}"; p="${BASH_REMATCH[2]}"; fi
  [[ "$h" =~ ^($_NAME\.)*$_NAME$ && ${#p} -le 5 ]] && ((10#$p >= 1 && 10#$p <= 65535)) && echo "[$h]:$((10#$p))"
}

now() {  # a setting as a person writes it: the CLI prints JSON
  [[ -x "$MKMG" ]] || return 0
  "$MKMG" settings get "$1" 2>/dev/null | python3 -I -c '
import json, sys
try: v = json.load(sys.stdin)
except ValueError: v = ""
sys.stdout.reconfigure(encoding="utf-8"); print(" ".join(str(v).split()))' || true
}

latin() {  # пример.рф → xn--e1afmkfd.xn--p1ai, as mail servers write it; anything else stays
  if [[ "$1" == *[![:ascii:]]* ]]; then
    python3 -I -c 'import os, sys
try: print(os.fsencode(sys.argv[1]).decode("utf-8").encode("idna").decode())
except UnicodeError: print("?")' "$1"
  else printf '%s\n' "$1"; fi
}

ask_mail() {
  local v d bad def list=()
  title "Почта" "Mail"
  def="$(now mail.hostname)"; v="$(hostname -f 2>/dev/null || hostname)"
  [[ -n "$def" ]] || { is_fqdn "$v" && def="$v"; } || true
  while :; do  # without it Postfix does not start
    ask A_HOST "$def" "Полное имя шлюза, например mx.example.ru" "Full name of the gateway, e.g. mx.example.com"
    A_HOST="$(latin "$A_HOST")"
    if is_fqdn "$A_HOST"; then break; fi
    wrong "Нужно полное имя с точкой." "A full name with a dot is needed."
  done
  while :; do
    ask A_DOMAINS "$(now mail.relay_domains)" "Ваши почтовые домены через пробел" "Your mail domains, separated by spaces"
    read -ra list <<<"${A_DOMAINS//[,;]/ }" || true; A_DOMAINS=""; bad=""
    for d in "${list[@]}"; do d="$(latin "$d")"; is_fqdn "$d" || bad="$d"; A_DOMAINS+="${A_DOMAINS:+ }$d"; done
    [[ -n "$bad" ]] || break
    wrong "Это не домен: $bad" "Not a domain: $bad"
  done
  ((A_LAB)) && return
  hint "Сюда шлюз отдаёт проверенную почту: Exchange или следующий шлюз. Порт, если не 25: mail.example.ru:2525" \
       "The gateway hands checked mail over to it: Exchange or the next gateway. A port other than 25: mail.example.com:2525"
  while :; do
    def="$(now mail.inbound_next_hop)"
    ask A_NEXT "$def" "Ваш почтовый сервер" "Your mail server"
    [[ -n "$A_NEXT" && "$A_NEXT" != "$def" ]] || break  # as it was: also in a form this menu does not write
    v="$(hop "$A_NEXT")" && [[ -n "$v" ]] && { A_NEXT="$v"; break; }
    wrong "Нужны имя или IP-адрес, порт через двоеточие." "A name or an IP address, the port after a colon."
  done
}

ask_ad() {
  local first="${A_DOMAINS%% *}" def
  title "Active Directory" "Active Directory"
  hint "Шлюз скачивает список ящиков и отказывает письмам на несуществующие адреса. Без AD принимает всё на ваши домены." \
       "The gateway downloads the list of mailboxes and refuses mail for unknown addresses. Without AD it takes everything for your domains."
  def=n; [[ "$(now ad.recipient_check)" == on && -n "$(now ad.servers)" ]] && def=y  # connected already
  if ! yes_no "$def" "Сверять получателей с AD?" "Check recipients in AD?"; then A_AD=off; return; fi
  A_AD=on
  while :; do
    ask A_DC "$(now ad.servers)" "Контроллеры домена через пробел" "Domain controllers, separated by spaces"
    [[ -n "$A_DC" ]] && break
    wrong "Укажите хотя бы один." "At least one is needed."
  done
  A_DC="${A_DC//[,;]/ }"
  def="$(now ad.base_dn)"; [[ -n "$def" || -z "$first" ]] || def="DC=${first//./,DC=}"
  while :; do
    ask A_BASE "$def" "Где искать ящики (Base DN)" "Where the mailboxes are (Base DN)"
    A_BASE="$(sed -E 's/ *, */,/g; s/ *= */=/g' <<<"$A_BASE")"
    [[ "$A_BASE" =~ ^[A-Za-z]+=[^,=]+(,[A-Za-z]+=[^,=]+)*$ ]] && break
    wrong "Нужен вид DC=example,DC=ru или OU=Почта,DC=example,DC=ru." "Expected DC=example,DC=com or OU=Mail,DC=example,DC=com."
  done
  ask A_BIND "$(now ad.bind_user)" "Учётная запись для чтения AD, например svc-mail@example.ru" "Account that reads AD, e.g. svc-mail@example.com"
  printf '%s: ' "$(t "Её пароль$([[ ! -s /etc/mkmg/ad.secret ]] || echo " (пусто: оставить прежний)")" "Its password$([[ ! -s /etc/mkmg/ad.secret ]] || echo " (empty: keep)")")"; IFS= read -rs A_ADPW || gone; echo
}

ask_admin() {
  title "Вход в консоль" "Sign-in to the console"
  while :; do
    ask A_ADMIN admin "Имя администратора" "Name of the administrator"
    A_ADMIN="${A_ADMIN,,}"
    [[ "$A_ADMIN" =~ ^[a-z0-9][a-z0-9._-]{0,63}$ ]] && break
    wrong "Только латинские буквы, цифры, точка, дефис и подчёркивание." "Letters, digits, dot, dash and underscore only."
  done
  new_password A_PW "для $A_ADMIN" "for $A_ADMIN"
}

first_install() {
  local kind
  title "Установка MK MG" "Installation of MK MG"
  say "  1. Обычная: шлюз работает с настоящей почтой" "  1. Usual: the gateway works with real mail"
  say "  2. Лаборатория: письма наружу не уходят, вход в консоль без пароля" "  2. Lab: no mail leaves the server, the console opens without a password"
  say "  0. Выход" "  0. Exit"
  choose kind 2 1
  [[ "$kind" == 0 ]] && exit 0
  [[ "$kind" == 2 ]] && A_LAB=1
  say "Домены и почтовый сервер можно пока не указывать: настроите потом в консоли." "The domains and the mail server may be left empty: set them later in the console."
  ask_mail
  if ((A_LAB)); then
    A_NEXT="$SINK_HOP"; A_AD=off; A_ADMIN=admin; A_PW="$(head -c 24 /dev/urandom | base64 | tr -d '/+=')"
    TEST_SINK=1; DEV_PWLESS=on
  else
    ask_ad; ask_admin
  fi
  if systemctl is-active --quiet firewalld; then
    title "Брандмауэр" "Firewall"
    if yes_no y "Открыть порты почты и консоли?" "Open the ports of mail and of the console?"; then OPEN_FW=1; fi
  fi
  title "Проверьте" "Check"
  local none; none="$(t "настрою в консоли" "later in the console")"
  say "  Имя шлюза:        ${A_HOST:-$none}" "  Gateway name:     ${A_HOST:-$none}"
  say "  Домены:           ${A_DOMAINS:-$none}" "  Domains:          ${A_DOMAINS:-$none}"
  if ((A_LAB)); then say "  Режим:            лаборатория" "  Mode:             lab"
  else
    say "  Почтовый сервер:  ${A_NEXT:-$none}" "  Mail server:      ${A_NEXT:-$none}"
    if [[ "$A_AD" == on ]]; then say "  Active Directory: $A_DC" "  Active Directory: $A_DC"
    else say "  Active Directory: нет" "  Active Directory: no"; fi
    say "  Администратор:    $A_ADMIN" "  Administrator:    $A_ADMIN"
  fi
  yes_no y "Устанавливаем?" "Install?" || { say "Ничего не изменено." "Nothing is changed."; exit 0; }
  echo; say "Это займёт около 10 минут, больше всего — загрузка баз антивируса." "It takes about 10 minutes, most of it the antivirus signatures."
}

put() {  # key, value: one setting, written only when it differs; the reason of a refusal is shown
  local out
  [[ "$2" == "$(now "$1")" ]] && return 0
  out="$("$MKMG" settings set "$1" "$2" --actor install 2>&1)" && return 0
  wrong "Не принято: $1 = $2" "Not accepted: $1 = $2" >&"$UI_OUT"; echo "  $out" >&"$UI_OUT"
  PUT_BAD=1
  return 0
}

apply_answers() {  # after the program is installed, before Postfix is configured
  PUT_BAD=0 AD_OK=""
  if [[ -n "$A_HOST" ]]; then put mail.hostname "$A_HOST"; fi
  if [[ -n "$A_DOMAINS" ]]; then put mail.relay_domains "$A_DOMAINS"; fi
  if [[ -n "$A_NEXT" ]]; then put mail.inbound_next_hop "$A_NEXT"; fi
  if ((A_LAB)); then put mail.outbound_next_hop "$SINK_HOP"; fi
  if [[ "$A_AD" == off ]]; then put ad.recipient_check off
  elif [[ "$A_AD" == on ]]; then
    put ad.servers "$A_DC"; put ad.base_dn "$A_BASE"; put ad.bind_user "$A_BIND"
    if [[ -n "$A_ADPW" ]]; then
      ( umask 027; printf '%s\n' "$A_ADPW" > /etc/mkmg/ad.secret.new ); chown root:mkmg /etc/mkmg/ad.secret.new
      chmod 640 /etc/mkmg/ad.secret.new; mv -f /etc/mkmg/ad.secret.new /etc/mkmg/ad.secret
    fi
    put ad.recipient_check on
    if ((!PUT_BAD)) && "$MKMG" ad sync; then AD_OK=1; else AD_OK=0; fi
  fi
  if [[ -n "$A_ADMIN" ]]; then set_admin "$A_ADMIN" "$A_PW" || ADMIN_BAD=1; fi
}

set_admin() {  # name, password: a new account; the one there is gets the password, the role and is switched on
  local out
  if "$MKMG" users list 2>/dev/null | cut -f1 | grep -qxF -- "$1"; then
    out="$(printf '%s\n' "$2" | "$MKMG" users passwd "$1" --password-stdin --actor install 2>&1)" \
      && out="$("$MKMG" users set "$1" --role admin --enable --actor install 2>&1)" && return 0
  else
    out="$(printf '%s\n' "$2" | "$MKMG" users add "$1" --role admin --password-stdin --actor install 2>&1)" && return 0
  fi
  wrong "Учётная запись не создана: $out" "The account is not made: $out" >&"$UI_OUT"
  return 1
}

address() {
  local ip port; ip="$(hostname -I 2>/dev/null | awk '{print $1}')"
  port="$(sed -n 's/^MKMG_CONSOLE_PORT=//p' /etc/mkmg/mkmg.env 2>/dev/null | tail -1)"
  echo "https://${ip:-$(hostname)}:${port:-8006}/"
}

PROBLEMS=()
problem() { echo "WARNING: $2" >&2; PROBLEMS+=("$(t "$1" "$2")"); }  # goes to the log, and is shown at the end

ad_result() {
  if [[ "${AD_OK:-}" == 1 ]]; then say "  Список ящиков из AD скачан." "  The mailbox list from AD is downloaded."; fi
  if [[ "${AD_OK:-}" == 0 ]]; then wrong "Список ящиков из AD не скачан: почта на ваши домены ждёт. Проверьте «Управление пользователями → LDAP/AD»." \
       "The mailbox list from AD is not downloaded: mail for your domains waits. Check User Management → LDAP/AD."; fi
}

farewell() {
  local p
  if ((${#PROBLEMS[@]})); then
    title "Установлено, но не всё работает" "Installed, but not everything works"
    for p in "${PROBLEMS[@]}"; do wrong "✘ $p" "✘ $p"; done
    hint "Подробности: $LOG" "Details: $LOG"
  elif ((UPDATE)); then title "Обновлено, шлюз работает" "Updated, the gateway works"
  else title "Готово, шлюз работает" "Done, the gateway works"; fi
  if ((UPDATE)); then say "  Консоль: $(address)" "  Console: $(address)"; return; fi
  say "  Консоль: $(address)" "  Console: $(address)"
  if ((A_LAB)); then say "  Вход без пароля. Письма складываются в /var/lib/mkmg-sink." "  No password is asked. Mail is kept in /var/lib/mkmg-sink."
  elif [[ -n "$A_ADMIN" && -z "${ADMIN_BAD:-}" ]]; then say "  Имя: $A_ADMIN, пароль — который вы ввели." "  Name: $A_ADMIN, with the password you typed."; fi
  hint "Браузер предупредит о сертификате: он временный, замените его в «Конфигурация → Сертификаты»." \
       "The browser warns about the certificate: it is temporary, replace it in Configuration → Certificates."
  ad_result
  if ((!A_LAB)); then hint "Исходящая почта, если пойдёт через шлюз, настраивается в «Конфигурация → Почтовый прокси»." \
       "Outbound mail, if it goes through the gateway, is set in Configuration → Mail Proxy."; fi
}

state() {
  local u s port
  title "Состояние" "State"
  say "  Версия:  $(basename "$(readlink /opt/mkmg/current)")" "  Version: $(basename "$(readlink /opt/mkmg/current)")"
  say "  Консоль: $(address)" "  Console: $(address)"
  for u in mkmg-console mkmg-policy postfix postgresql spamassassin mkmg-clamd mkmg-unbound; do
    s="$(systemctl is-active "$u" 2>/dev/null || true)"
    if [[ "$s" == active ]]; then say "  ✔ $u" "  ✔ $u"; else wrong "✘ $u: $s" "✘ $u: $s"; fi
  done
  for port in "$(now mail.port_in)" "$(now mail.port_out)"; do
    if [[ -n "$(ss -Hltn "sport = :$port" 2>/dev/null)" ]]; then say "  ✔ порт $port" "  ✔ port $port"; else wrong "✘ порт $port закрыт" "✘ port $port is closed"; fi
  done
  say "  Писем в очереди: $(find /var/spool/postfix/{active,deferred,hold,incoming} -type f 2>/dev/null | wc -l)" \
      "  Messages in the queue: $(find /var/spool/postfix/{active,deferred,hold,incoming} -type f 2>/dev/null | wc -l)"
}

remove() {
  local word
  title "Удаление MK MG" "Removal of MK MG"
  say "  1. Удалить программу, данные оставить" "  1. Remove the program, keep the data"
  say "  2. Удалить всё: карантин, настройки, правила, ключи. Вернуть нельзя" "  2. Remove everything: quarantine, settings, rules, keys. There is no way back"
  say "  0. Назад" "  0. Back"
  choose word 2 0
  [[ "$word" == 0 ]] && return
  local purge=(); [[ "$word" == 2 ]] && purge=(--purge)
  ask word "" "Почта через этот шлюз перестанет ходить. Напишите «удалить»" "Mail through this gateway stops. Type \"remove\""
  [[ "$word" == удалить || "$word" == remove ]] || { say "Ничего не удалено." "Nothing is removed."; return; }
  trap - INT
  if bash "$HERE/uninstall.sh" "${purge[@]}"; then say "Удалено." "Removed."; exit 0; fi
  wrong "Удалено не всё, причина выше. Исправьте её и повторите." "Not everything is removed, the reason is above. Correct it and repeat."
  exit 1
}

passwordless() {
  local env=/etc/mkmg/mkmg.env
  title "Вход без пароля" "Sign-in without a password"
  if grep -q '^MKMG_DEV_PASSWORDLESS=on' "$env"; then
    yes_no y "Сейчас включён: консоль открыта каждому, кто до неё достанет. Выключить?" "It is on: the console is open to everybody who reaches it. Turn it off?" || return 0
    sed -i '/^MKMG_DEV_PASSWORDLESS=/d' "$env"
  else
    yes_no n "Только для лаборатории: консоль откроется каждому, кто до неё достанет. Включить?" "For a lab only: the console opens to everybody who reaches it. Turn it on?" || return 0
    echo "MKMG_DEV_PASSWORDLESS=on" >> "$env"
  fi
  systemctl restart mkmg-console && say "Готово." "Done."
}

mail_settings() {
  local port
  ask_mail; ask_ad
  yes_no y "Применить?" "Apply?" || return 0
  apply_answers; ad_result
  if ! "$MKMG" postfix apply || ! systemctl enable --now postfix; then
    wrong "Настройки сохранены, но почта не запустилась: причина выше." "Saved, but mail did not start: the reason is above."; return 0
  fi
  sleep 2
  for port in "$(now mail.port_in)" "$(now mail.port_out)"; do
    [[ -n "$(ss -Hltn "sport = :$port" 2>/dev/null)" ]] || { wrong "Порт $port закрыт: см. «Состояние»." "Port $port is closed: see State."; return 0; }
  done
  if ((PUT_BAD)); then wrong "Применено не всё: что не принято, написано выше." "Not all of it is applied: what was refused is above."
  else say "Применено, почта работает." "Applied, mail works."; fi
}

installed_menu() {
  local what
  while :; do
    title "MK MG установлен" "MK MG is installed"
    say "  1. Обновить" "  1. Update"
    say "  2. Почта и Active Directory" "  2. Mail and Active Directory"
    say "  3. Администратор консоли: создать или сменить пароль" "  3. Administrator of the console: make one or change the password"
    say "  4. Состояние" "  4. State"
    say "  5. Вход без пароля (только для лаборатории)" "  5. Sign-in without a password (lab only)"
    say "  6. Удалить" "  6. Remove"
    say "  0. Выход" "  0. Exit"
    choose what 6 1
    case "$what" in
      0) exit 0 ;;
      1) return ;;
      2) mail_settings ;;
      3) ask_admin; if set_admin "$A_ADMIN" "$A_PW"; then say "Готово: $A_ADMIN" "Done: $A_ADMIN"; fi; A_ADMIN="" A_PW="" ;;
      4) state ;;
      5) passwordless ;;
      6) remove ;;
    esac
  done
}

menu() {
  local n
  trap gone INT
  printf '\n\033[1mMK MG\033[0m\n  1. Русский\n  2. English\n'
  choose n 2 1; [[ "$n" == 0 ]] && exit 0; [[ "$n" == 2 ]] && UI=en
  if [[ -e "$UNFINISHED" ]]; then
    say "Прошлая установка не закончена, начнём её заново: сделанное сохранится." "The last installation is not finished: it starts again, what is done stays."
    first_install
  elif [[ -x "$MKMG" ]]; then UPDATE=1; installed_menu
  elif [[ -s /etc/mkmg/mkmg.env ]] && yes_no y "На сервере остались данные прежней установки. Поставить программу с прежними настройками?" \
         "The data of an earlier installation are here. Install the program with the settings as they were?"; then UPDATE=1
  else first_install; fi
  trap - INT
}

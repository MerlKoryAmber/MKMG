#!/usr/bin/env bash
# MK MG stage gate on a LAB host with the test sink (install.sh --test-sink). Never run on a production host:
# it stops PostgreSQL for a few seconds and changes ad.servers temporarily (restored at the end).
#
#   verify.sh --rcpt EXISTING@DOMAIN                        everything
#   verify.sh --rcpt EXISTING@DOMAIN --only "ADR-0034,DKIM"  sections with these words in the name (and what they need)
#   verify.sh --list                                        the names of the sections
#
# EXISTING@DOMAIN: an address that has a mailbox in AD (DOMAIN must be in mail.relay_domains).
# Synthetic messages use the claude-verify- prefix and are removed from the sink, queue and DB afterwards.
set -uo pipefail
HERE="$(cd "$(dirname "$0")" && pwd)"  # before cd: started by a relative path it would look for its files in /
[[ -n "${MKMG_GATE_PART:-}" ]] && { HERE=${MKMG_GATE_HERE:?}; rm -f "$0"; }  # a script made below: bash keeps it open
cd /  # runuser to mkmg/postgres must not start in /root
RCPT=""; ONLY=""; ARGS=("$@")
while [[ $# -gt 0 ]]; do
  case "$1" in --rcpt) RCPT="${2:?}"; shift 2 ;;
    --only) ONLY="${2:?}"; shift 2 ;;
    --list) exec python3 -I "$HERE/verify_part.py" "$HERE/verify.sh" --list ;;
    *) echo "unknown argument: $1" >&2; exit 2 ;; esac
done
[[ $EUID -eq 0 && -n "$RCPT" ]] || { echo "run as root: verify.sh --rcpt user@domain" >&2; exit 2; }
systemctl is-active --quiet mkmg-test-sink || { echo "test sink not running: lab hosts only" >&2; exit 2; }
if [[ -n "$ONLY" && -z "${MKMG_GATE_PART:-}" ]]; then
  PART=$(mktemp /root/claude-verify-part.XXXXXX)
  python3 -I "$HERE/verify_part.py" "$HERE/verify.sh" --only "$ONLY" "$PART" || { rm -f "$PART"; exit 2; }
  MKMG_GATE_PART=1 MKMG_GATE_HERE="$HERE" exec bash "$PART" "${ARGS[@]}"
fi
DOMAIN="${RCPT#*@}"
MKMG=/opt/mkmg/current/venv/bin/mkmg
SINK=/var/lib/mkmg-sink
START_EPOCH=$(date +%s)
NONCE="claude-verify-$(date +%s)-$RANDOM"
FROM="$NONCE@example.org"
PASS=0; FAIL=0
ok()   { echo "PASS  $*"; PASS=$((PASS+1)); }
bad()  { echo "FAIL  $*"; FAIL=$((FAIL+1)); }
# one value costs a second: before the first section and in the cleanup all of them are read at once
declare -A SNAP=(); SNAP_ON=0
snap() {
  local k v
  SNAP=()
  while IFS= read -r -d '' k && IFS= read -r -d '' v; do SNAP[$k]=$v; done < <(
    runuser -u mkmg -- /opt/mkmg/current/venv/bin/python -I -c 'from gw import cli, config
with cli._session(config.load_for_cli()) as s:
    svc = cli.SettingsService(s)
    print(*(f"{k}\0{svc.get(k)}" for k in cli.REGISTRY), sep="\0", end="\0")')
  SNAP_ON=$(( ${#SNAP[@]} > 0 ))  # nothing read: one by one, as in the sections
}
setting() {
  if ((SNAP_ON)) && [[ -v SNAP[$1] ]]; then printf '%s\n' "${SNAP[$1]}"; return; fi
  $MKMG settings get "$1" | python3 -c 'import json,sys; print(json.load(sys.stdin))'
}
put() {  # KEY VALUE; what stands already is not written again
  local rc=0
  ((SNAP_ON)) && [[ -v SNAP[$1] && "${SNAP[$1]}" == "$2" ]] && return 0
  $MKMG settings set "$1" "$2" --actor claude-verify || rc=$?
  ((SNAP_ON)) && snap
  return $rc
}
snap

# Whatever happens (failure, Ctrl-C, kill): PostgreSQL up, ad.servers and spam thresholds back,
# synthetic mail removed (sink, queue, database). What is in the quarantine stays there with its records until
# its term ends (owner 22.12.2026).
ORIG_AD_SERVERS=$(setting ad.servers); AD_FAKE=0; AD_WAS="|0"; ADR_BAK=""
ad_fake_off() {  # the list that stood for AD on a host without it
  ((AD_FAKE)) || return 0
  sqlv "delete from ad_addresses where address = lower(:'a');" "$RCPT"; sqlv "update ad_sync_state set last_ok_at = nullif(:'a', '')::timestamptz, address_count = :'b'::int where id = 1;" "${AD_WAS%|*}" "${AD_WAS#*|}"; AD_FAKE=0
}
ORIG_LOW=$(setting spam.threshold_low); ORIG_MID=$(setting spam.threshold_mid)
ORIG_PUBLIC_URL=$(setting quarantine.public_url); ORIG_SERIES=$(setting quarantine.link_series); ORIG_LINK=$(setting quarantine.link_login); ORIG_PREVIEW=$(setting quarantine.preview_users 2>/dev/null || echo off)
ORIG_DKIM_SIGN=$(setting dkim.sign); ORIG_DKIM_SEL=$(setting dkim.selector)
ORIG_TRANSPORTS=$(setting mail.transports); ORIG_RATE=$(setting out.rate_limit_per_domain)
ORIG_HOSTS=$(setting mail.delivery_hosts); ORIG_SCORES=$(setting spam.custom_scores)
ORIG_DNSBL=$(setting dnsbl.sites); ORIG_DNSBL_T=$(setting dnsbl.threshold); ORIG_DNSBL_M=$(setting dnsbl.mark_threshold)
ORIG_KAM=$(setting kam.mode); ORIG_KAM_SCORES=$(setting kam.scores); ORIG_KAM_T=$(setting kam.timeout_seconds)
ORIG_SPAM_CHECK=$(setting checks.spam); ORIG_DMARC=$(setting dmarc.check); ORIG_SPF_ACT=$(setting spf.fail_action)
ORIG_MODEL_SHADOW=$(setting model.shadow); ORIG_MODEL_PATH=$(setting model.path)
ORIG_ADMIN=$(setting notify.admin_address); ORIG_HOUR=$(setting notify.report_hour); ORIG_BK_MAIL=$(setting notify.backup)
ORIG_RETENTION=$(setting quarantine.retention_days)
qr_get() { echo "$(setting quarantine.daily_report)|$(setting quarantine.report_days)|$(setting quarantine.report_times)|$(setting quarantine.report_content)"; }
qr_set() {  # the schedule of the letters about the quarantine: on|days|times|content
  local v; IFS='|' read -r -a v <<<"$1"
  put quarantine.daily_report "${v[0]}" >/dev/null 2>&1
  put quarantine.report_days "${v[1]}" >/dev/null 2>&1
  put quarantine.report_times "${v[2]}" >/dev/null 2>&1
  put quarantine.report_content "${v[3]}" >/dev/null 2>&1
}
ORIG_QR=$(qr_get)
ORIG_DAILY=$(setting notify.daily_report); STATE_BAK=$(mktemp -d /root/claude-verify-state.XXXXXX)
cp -p /var/lib/mkmg/report-day /var/lib/mkmg/last-backup.json "$STATE_BAK/" 2>/dev/null  # with owner and mode
ORIG_TERM=$(setting terminal.enabled); ORIG_LEARN=$(setting learn.enabled); ORIG_LEARN_NETS=$(setting learn.networks); LEARN_PORT=$(setting learn.port)
ORIG_HAM=$(setting learn.ham_enabled); HAM_PORT=$(setting learn.ham_port); ORIG_SENDERS=$(setting learn.senders)
export PORT_IN PORT_OUT; PORT_IN=$(setting mail.port_in); PORT_OUT=$(setting mail.port_out)
ORIG_IN=$PORT_IN; ORIG_OUT=$PORT_OUT
LEARN_MAXID=$(runuser -u mkmg -- psql -qtA -d mkmg -c "select coalesce(max(id), 0) from labels" 2>/dev/null)
LEARN_MAXID=${LEARN_MAXID:-0}
LAST_TRAIN_EXISTED=0; [[ -e /var/lib/mkmg/model/last_train.json ]] && LAST_TRAIN_EXISTED=1
CANDIDATE_EXISTED=0; [[ -e /var/lib/mkmg/model/candidate.json ]] && CANDIDATE_EXISTED=1
FW_BEFORE=$(firewall-cmd --list-ports 2>/dev/null)
RULES_BAK=$(mktemp /root/claude-verify-rules.XXXXXX)
$MKMG rules export > "$RULES_BAK" 2>/dev/null || : > "$RULES_BAK"  # the order of the rules comes back too
for m in candidate last_train; do  # the owner's files come back as they were
  [[ -e /var/lib/mkmg/model/$m.json ]] && cp -p /var/lib/mkmg/model/$m.json "$RULES_BAK.$m"
done
PORT=$(sed -n 's/^MKMG_WEB_PORT=//p' /etc/mkmg/mkmg.env 2>/dev/null); PORT=${PORT:-8600}
CONSOLE_PORT=$(sed -n 's/^MKMG_CONSOLE_PORT=//p' /etc/mkmg/mkmg.env 2>/dev/null); CONSOLE_PORT=${CONSOLE_PORT:-8006}
restore_thresholds() {  # mid first: the three thresholds must stay in order low <= mid <= high
  put spam.threshold_mid "$ORIG_MID" >/dev/null 2>&1
  put spam.threshold_low "$ORIG_LOW" >/dev/null 2>&1
}
ORIG_CONSOLE_PORT=$CONSOLE_PORT
declare -A ORIG_SY; for k in host port protocol format tls_ca tls_name send_postfix; do ORIG_SY[$k]=$(setting "syslog.$k"); done
ORIG_SY_ON=$(setting syslog.enabled); SYPID=""; SYD=""; SYJ=""
sy_back() {  # the settings as they were; off first, so that nothing of ours goes to the owner's server
  [[ "$ORIG_SY_ON" == on ]] && return 0  # the section did not touch them
  local k
  if [[ "$(setting syslog.enabled)" == on ]]; then
    $MKMG settings set syslog.enabled off --actor claude-verify >/dev/null
    for k in $(seq 1 40); do [[ "$(sqlv "select count(*) from events_out where :'a' = '';" "")" == 0 ]] && break; sleep 1; done
  fi
  for k in "${!ORIG_SY[@]}"; do $MKMG settings set "syslog.$k" "${ORIG_SY[$k]}" --actor claude-verify >/dev/null; done
}
pending_port() { python3 -I -c 'import json
try: s = json.load(open("/etc/mkmg/net/console.json"))
except OSError: s = {}
print(s.get("id", "") if s.get("phase") == "pending" else "")'; }
. "$HERE/verify-access.sh"
. "$HERE/verify-direct.sh"
CLEANED=0
cleanup() {
  ((CLEANED)) && return 0
  CLEANED=1
  local db_up=0 problems=() id
  systemctl unmask --runtime postgresql 2>/dev/null
  systemctl is-active --quiet postgresql || systemctl start postgresql
  if [[ -n "$SYD" && -d "$SYD" ]]; then  # stopped in the middle of the syslog section
    [[ -z "$SYPID" ]] || kill "$SYPID" 2>/dev/null
    sy_back || problems+=("syslog settings"); rm -rf "$SYD" "$SYJ"
  fi
  for u in mkmg-clamd spamassassin; do systemctl is-active --quiet "$u" || systemctl start "$u"; done
  for _ in $(seq 1 90); do runuser -u postgres -- psql -qtAc 'select 1' >/dev/null 2>&1 && { db_up=1; break; }; sleep 1; done
  if ((db_up)); then
    access_back || problems+=("settings of the access section")
    direct_back || problems+=("mail.outbound_mode")
    snap
    for _ in 1 2 3; do
      [[ "$(setting ad.servers)" == "$ORIG_AD_SERVERS" ]] && break
      put ad.servers "$ORIG_AD_SERVERS" >/dev/null 2>&1; sleep 1
    done
    [[ "$(setting ad.servers)" == "$ORIG_AD_SERVERS" ]] || problems+=("ad.servers is not $ORIG_AD_SERVERS")
    restore_thresholds
    put quarantine.public_url "$ORIG_PUBLIC_URL" >/dev/null 2>&1
    put quarantine.link_login "$ORIG_LINK" >/dev/null 2>&1
    put quarantine.preview_users "$ORIG_PREVIEW" >/dev/null 2>&1
    [[ "$(setting quarantine.preview_users)" == "$ORIG_PREVIEW" ]] || problems+=("quarantine.preview_users is not $ORIG_PREVIEW")
    put quarantine.link_series "$ORIG_SERIES" >/dev/null 2>&1  # links the owner has work again
    [[ "$(setting quarantine.link_login)/$(setting quarantine.link_series)" == "$ORIG_LINK/$ORIG_SERIES" ]] || problems+=("links from the letters are not as before the run")
    put dkim.sign "$ORIG_DKIM_SIGN" >/dev/null 2>&1
    put dkim.selector "$ORIG_DKIM_SEL" >/dev/null 2>&1
    put out.rate_limit_per_domain "$ORIG_RATE" >/dev/null 2>&1
    put model.shadow "$ORIG_MODEL_SHADOW" >/dev/null 2>&1
    put model.path "$ORIG_MODEL_PATH" >/dev/null 2>&1
    if [[ "$(setting mail.transports)" != "$ORIG_TRANSPORTS" || "$(setting mail.delivery_hosts)" != "$ORIG_HOSTS" ]]; then
      put mail.transports "$ORIG_TRANSPORTS" >/dev/null 2>&1
      put mail.delivery_hosts "$ORIG_HOSTS" >/dev/null 2>&1
      $MKMG postfix apply >/dev/null 2>&1
    fi
    ad_fake_off
    if [[ -n "$ADR_BAK" && -s "$ADR_BAK" ]]; then
      $MKMG rules import "$ADR_BAK" --apply --actor claude-verify >/dev/null 2>&1 && rm -f "$ADR_BAK" "$ADR_BAK.new" || problems+=("rules after the AD check: $ADR_BAK")
    fi
    [[ "$(setting checks.spam)" == "$ORIG_SPAM_CHECK" ]] || put checks.spam "$ORIG_SPAM_CHECK" >/dev/null 2>&1
    [[ "$(setting checks.spam)" == "$ORIG_SPAM_CHECK" ]] || problems+=("checks.spam is not '$ORIG_SPAM_CHECK'")
    [[ "$(setting mail.delivery_hosts)" == "$ORIG_HOSTS" ]] || problems+=("mail.delivery_hosts is not '$ORIG_HOSTS'")
    if [[ "$(setting spam.custom_scores)" != "$ORIG_SCORES" ]]; then
      put spam.custom_scores "$ORIG_SCORES" >/dev/null 2>&1
      $MKMG checks apply >/dev/null 2>&1
    fi
    [[ "$(setting spam.custom_scores)" == "$ORIG_SCORES" ]] || problems+=("spam.custom_scores is not '$ORIG_SCORES'")
    systemctl kill -s CONT mkmg-spamd-kam >/dev/null 2>&1
    put kam.timeout_seconds "$ORIG_KAM_T" >/dev/null 2>&1
    if [[ "$(setting kam.mode)" != "$ORIG_KAM" || "$(setting kam.scores)" != "$ORIG_KAM_SCORES" ]]; then
      put kam.scores "$ORIG_KAM_SCORES" >/dev/null 2>&1
      put kam.mode "$ORIG_KAM" >/dev/null 2>&1
      $MKMG checks apply >/dev/null 2>&1
    fi
    [[ "$(setting kam.mode)" == "$ORIG_KAM" && "$(setting kam.scores)" == "$ORIG_KAM_SCORES" ]] \
      || problems+=("kam.mode / kam.scores are not '$ORIG_KAM' / '$ORIG_KAM_SCORES'")
    if [[ "$(setting dnsbl.sites)" != "$ORIG_DNSBL" || "$(setting dnsbl.threshold)" != "$ORIG_DNSBL_T" \
          || "$(setting dnsbl.mark_threshold)" != "$ORIG_DNSBL_M" ]]; then
      put dnsbl.mark_threshold 0 >/dev/null 2>&1
      put dnsbl.sites "$ORIG_DNSBL" >/dev/null 2>&1
      put dnsbl.threshold "$ORIG_DNSBL_T" >/dev/null 2>&1
      put dnsbl.mark_threshold "$ORIG_DNSBL_M" >/dev/null 2>&1
      $MKMG postfix apply >/dev/null 2>&1
    fi
    [[ "$(setting dnsbl.sites)" == "$ORIG_DNSBL" && "$(setting dnsbl.threshold)" == "$ORIG_DNSBL_T" \
       && "$(setting dnsbl.mark_threshold)" == "$ORIG_DNSBL_M" ]] \
      || problems+=("dnsbl.sites / threshold / mark_threshold are not '$ORIG_DNSBL' / $ORIG_DNSBL_T / $ORIG_DNSBL_M")
    put notify.admin_address "$ORIG_ADMIN" >/dev/null 2>&1
    put notify.report_hour "$ORIG_HOUR" >/dev/null 2>&1
    put notify.backup "$ORIG_BK_MAIL" >/dev/null 2>&1
    put notify.daily_report "$ORIG_DAILY" >/dev/null 2>&1
    rm -f /var/lib/mkmg/report-day /var/lib/mkmg/last-backup.json
    cp -p "$STATE_BAK"/* /var/lib/mkmg/ 2>/dev/null; rm -rf "$STATE_BAK"
    [[ "$(setting notify.admin_address)" == "$ORIG_ADMIN" && "$(setting notify.report_hour)" == "$ORIG_HOUR" \
       && "$(setting notify.backup)" == "$ORIG_BK_MAIL" && "$(setting notify.daily_report)" == "$ORIG_DAILY" ]] \
      || problems+=("notify.admin_address / report_hour / backup / daily_report are not as before the run")
    put quarantine.retention_days "$ORIG_RETENTION" >/dev/null 2>&1
    [[ "$(setting quarantine.retention_days)" == "$ORIG_RETENTION" ]] || problems+=("quarantine.retention_days is not $ORIG_RETENTION")
    [[ "$(qr_get)" == "$ORIG_QR" ]] || qr_set "$ORIG_QR"
    [[ "$(qr_get)" == "$ORIG_QR" ]] || problems+=("the schedule of the quarantine reports is not $ORIG_QR")
    rm -f /etc/mkmg/dkim/claude-verify-bk.key /etc/mkmg/dkim/claude-verify-imp.key "$RULES_BAK.mkmg" "$RULES_BAK.dns"
    if [[ -e "$RULES_BAK.bkn" ]]; then  # the section of the backups was cut short: its copies hold our accounts
      for n in $(bk_ours); do rm -f "$BKDIR/$n"; done
      $MKMG backup index >/dev/null 2>&1; rm -f "$RULES_BAK.bkn" "$RULES_BAK.bk0"
    fi
    put spf.fail_action "$ORIG_SPF_ACT" >/dev/null 2>&1
    put dmarc.check "$ORIG_DMARC" >/dev/null 2>&1
    [[ "$(setting spf.fail_action)" == "$ORIG_SPF_ACT" && "$(setting dmarc.check)" == "$ORIG_DMARC" ]] \
      || problems+=("spf.fail_action / dmarc.check are not $ORIG_SPF_ACT / $ORIG_DMARC")
    if [[ "$(setting learn.enabled)" != "$ORIG_LEARN" || "$(setting learn.networks)" != "$ORIG_LEARN_NETS" ]]; then
      put learn.networks "$ORIG_LEARN_NETS" >/dev/null 2>&1
      put learn.enabled "$ORIG_LEARN" >/dev/null 2>&1
      $MKMG postfix apply >/dev/null 2>&1
    fi
    [[ "$(setting learn.enabled)" == "$ORIG_LEARN" ]] || problems+=("learn.enabled is not $ORIG_LEARN")
    if [[ "$(setting mail.port_in)/$(setting mail.port_out)" != "$ORIG_IN/$ORIG_OUT" || "$(setting learn.ham_enabled)" != "$ORIG_HAM" ]] \
        || ! ss -Hltn "sport = :$ORIG_IN" | grep -q . || ! ss -Hltn "sport = :$ORIG_OUT" | grep -q .; then
      put learn.ham_enabled "$ORIG_HAM" >/dev/null 2>&1
      put mail.port_in "$ORIG_IN" >/dev/null 2>&1
      put mail.port_out "$ORIG_OUT" >/dev/null 2>&1
      $MKMG postfix apply >/dev/null 2>&1
    fi
    [[ "$(setting mail.port_in)/$(setting mail.port_out)/$(setting learn.ham_enabled)" == "$ORIG_IN/$ORIG_OUT/$ORIG_HAM" ]] \
      || problems+=("mail ports / learn.ham_enabled are not $ORIG_IN/$ORIG_OUT/$ORIG_HAM")
    put learn.senders "$ORIG_SENDERS" >/dev/null 2>&1
    [[ "$(setting learn.senders)" == "$ORIG_SENDERS" ]] || problems+=("learn.senders is not '$ORIG_SENDERS'")
    runuser -u mkmg -- psql -qtA -d mkmg -c "delete from labels where source in ('port', 'hamport') and id > $LEARN_MAXID" >/dev/null 2>&1
    ((LAST_TRAIN_EXISTED)) || rm -f /var/lib/mkmg/model/last_train.json
    ((CANDIDATE_EXISTED)) || rm -f /var/lib/mkmg/model/candidate.json
    for m in candidate last_train; do
      [[ -e "$RULES_BAK.$m" ]] && cp -p "$RULES_BAK.$m" /var/lib/mkmg/model/$m.json && rm -f "$RULES_BAK.$m"
    done
    if [[ -s "$RULES_BAK" ]] && ! diff -q <($MKMG rules export 2>/dev/null) "$RULES_BAK" >/dev/null; then
      $MKMG rules import "$RULES_BAK" --apply --actor claude-verify >/dev/null 2>&1 \
        || problems+=("rules not restored: mkmg rules import $RULES_BAK --apply")
    fi
    [[ "$(setting dkim.sign)" == "$ORIG_DKIM_SIGN" ]] || problems+=("dkim.sign is not $ORIG_DKIM_SIGN")
    [[ "$(setting quarantine.public_url)" == "$ORIG_PUBLIC_URL" ]] || problems+=("quarantine.public_url is not '$ORIG_PUBLIC_URL'")
    [[ "$(setting spam.threshold_low)" == "$ORIG_LOW" && "$(setting spam.threshold_mid)" == "$ORIG_MID" ]] \
      || problems+=("spam thresholds are not $ORIG_LOW / $ORIG_MID")
  else
    problems+=("postgresql does not answer: start it, then: mkmg settings set ad.servers '$ORIG_AD_SERVERS'")
  fi
  systemctl start mkmg-backup.timer; systemctl is-active --quiet mkmg-backup.timer || problems+=("mkmg-backup.timer does not run")
  grep -rl -- "$NONCE" "$SINK" 2>/dev/null | xargs -r rm -f
  rm -f /etc/mkmg/dkim/claude-verify.key "$RULES_BAK.s6" "$RULES_BAK.ra" "$RULES_BAK.eml" "$RULES_BAK.tgz" "$RULES_BAK.cjg" "$RULES_BAK.aj" "$RULES_BAK.aj2" /var/lib/mkmg/model/claude-verify.json
  [[ ${#problems[@]} -eq 0 ]] && rm -f "$RULES_BAK"
  if [[ -e /etc/mkmg/net/pending.json ]] && grep -q claude-verify /etc/mkmg/net/pending.json; then  # stopped half-way
    $MKMG net settle --id "$(python3 -I -c 'import json; print(json.load(open("/etc/mkmg/net/pending.json"))["id"])')" >/dev/null 2>&1 \
      || problems+=("the network change of this run is still in force (mkmg net show)")
  fi
  id=$(pending_port); [[ -z "$id" ]] || $MKMG console-port settle --id "$id" >/dev/null 2>&1
  [[ "$($MKMG console-port show | sed -n 's/^ "port": \([0-9]*\).*/\1/p')" == "$ORIG_CONSOLE_PORT" ]] \
    || $MKMG console-port set "$ORIG_CONSOLE_PORT" >/dev/null 2>&1 || problems+=("the console port is not $ORIG_CONSOLE_PORT")
  [[ "$(firewall-cmd --list-ports 2>/dev/null | tr ' ' '\n' | sort)" == "$(tr ' ' '\n' <<<"$FW_BEFORE" | sort)" ]] || problems+=("firewalld ports differ from before the run")
  rm -f /var/lib/mkmg/net-draft.json
  put terminal.enabled "$ORIG_TERM" >/dev/null 2>&1
  [[ "$(setting terminal.enabled)" == "$ORIG_TERM" ]] || problems+=("terminal.enabled is not $ORIG_TERM")
  SNAP_ON=0
  if id claude-verify-term >/dev/null 2>&1; then
    pkill -KILL -u claude-verify-term 2>/dev/null; sleep 1
    userdel -r claude-verify-term >/dev/null 2>&1 || problems+=("system account claude-verify-term left")
  fi
  for u in claude-verify-audit claude-verify-admin; do $MKMG users delete "$u" --actor claude-verify >/dev/null 2>&1; done
  $MKMG users list 2>/dev/null | grep -q '^claude-verify-' && problems+=("console test accounts left (mkmg users list)")
  postqueue -j 2>/dev/null | python3 -I -c 'import json,sys
for l in sys.stdin:
    m = json.loads(l)
    if sys.argv[1] in json.dumps(m): print(m["queue_id"])' "$NONCE" | xargs -r -n1 postsuper -d >/dev/null 2>&1
  # refusals of this run still in the journal: read them now, so the delete below finds them (ADR-0020)
  systemctl start mkmg-rejects.service >/dev/null 2>&1
  runuser -u mkmg -- psql -qtA -d mkmg -v ON_ERROR_STOP=1 -v nonce="$NONCE%" <<'SQL' >/dev/null
-- an item without a file, made by this script, is not a message
delete from messages where gw_id in (select gw_id from quarantine_items where path like '%/claude-verify-none');
delete from actions_log where gw_id in (select gw_id from messages where env_from like :'nonce')
  and gw_id not in (select gw_id from quarantine_items);
delete from labels where gw_id in (select gw_id from recipients where address like :'nonce')
                      or gw_id in (select gw_id from messages where env_from like :'nonce');
delete from messages where (gw_id in (select gw_id from recipients where address like :'nonce')
                        or env_from like :'nonce') and gw_id not in (select gw_id from quarantine_items);
delete from ad_unknown where address like :'nonce';
delete from user_lists where owner like :'nonce' or pattern like :'nonce';
delete from rejects where sender like :'nonce' or recipient like :'nonce';
delete from rule_versions where rule_id in (select id from rules where name like :'nonce');
delete from rules where name like :'nonce';
delete from object_groups where name like :'nonce';
delete from web_sessions where user_name like 'claude-verify-%';
delete from api_keys where name like 'claude-verify%';
SQL
  (( $? == 0 )) || problems+=("synthetic rows not deleted from the database")
  if ((${#problems[@]})); then
    echo "STAND NOT RESTORED:" >&2; printf '  - %s\n' "${problems[@]}" >&2; return 1
  fi
  return 0
}
# EXIT runs the cleanup once; INT/TERM end the script (the EXIT trap then cleans up).
trap cleanup EXIT
trap 'exit 130' INT
trap 'exit 143' TERM

# smtp PORT FROM RCPT SUBJECT → prints "<rcpt code> <data code>" (data code "-" when RCPT was refused)
smtp() {
  python3 -I - "$@" <<'PY'
import smtplib, sys
port, sender, rcpt, subject = sys.argv[1:5]
s = smtplib.SMTP("127.0.0.1", int(port), timeout=60)
s.ehlo("verify.example.org")
s.mail(sender)
code, _ = s.rcpt(rcpt)
data = "-"
if code < 300:
    data, _ = s.data(f"From: <{sender}>\r\nTo: <{rcpt}>\r\nSubject: {subject}\r\n\r\nsynthetic test\r\n".encode())
s.quit()
print(code, data)
PY
}
sink_file() {  # file in the sink that contains $1, waiting up to 60 s
  for _ in $(seq 1 60); do f=$(grep -rl -- "$1" "$SINK" 2>/dev/null | head -1); [[ -n "$f" ]] && { echo "$f"; return 0; }; sleep 1; done
  return 1
}
gw_of() { sed -n 's/^X-MKMG-ID: \(gw-[0-9a-z]*\).*/\1/p' "$1" | head -1; }
TESTDATA="$HERE/testdata"; [[ -d "$TESTDATA" ]] || TESTDATA="$HERE/../testdata/eml"
# send_file HOST FROM RCPT FILE TAG → "<rcpt code> <data code>"; FILE=EICAR builds the test string on the fly
send_file() {
  python3 -I - "$@" <<'PY'
import smtplib, sys
host, sender, rcpt, path, tag = sys.argv[1:6]
if path == "EXE":  # a message with a (harmless, truncated) Windows executable attachment
    data = (b"Subject: claude-verify exe\r\nFrom: <" + sender.encode() + b">\r\nMIME-Version: 1.0\r\n"
            b"Content-Type: multipart/mixed; boundary=b\r\n\r\n--b\r\nContent-Type: text/plain\r\n\r\n"
            b"invoice attached\r\n--b\r\nContent-Type: application/octet-stream; name=invoice.exe\r\n"
            b"Content-Disposition: attachment; filename=invoice.exe\r\nContent-Transfer-Encoding: base64\r\n\r\n"
            b"TVqQAAMAAAAEAAAA//8AALgAAAAAAAAAQAAAAA==\r\n--b--\r\n")
elif path == "EICAR":  # assembled here: the repository never stores the EICAR string
    data = (b"Subject: claude-verify EICAR\r\nFrom: <" + sender.encode() + b">\r\n\r\n"
            + b"X5O!P%@AP[4\\PZX54(P^)7CC)7}$" + b"EICAR-STANDARD-ANTIVIRUS-TEST-FILE!$H+H*\r\n")
elif path == "EICAR-NUL":  # a zero byte in the subject: PostgreSQL refuses it, the message waited for ever
    import base64
    data = (b"Subject: =?utf-8?B?" + base64.b64encode("Сч\0ёт".encode()) + b"?=\r\nFrom: <" + sender.encode() + b">\r\n\r\n"
            + b"X5O!P%@AP[4\\PZX54(P^)7CC)7}$" + b"EICAR-STANDARD-ANTIVIRUS-TEST-FILE!$H+H*\r\n")
elif path == "BADNAME":  # Python's email raises on this name; it used to be a retry until the queue lifetime
    data = (b"Subject: claude-verify name\r\nFrom: <" + sender.encode() + b">\r\nMIME-Version: 1.0\r\n"
            b"Content-Type: application/octet-stream\r\nContent-Disposition: attachment; filename*=idna''%ff%ff\r\n\r\nx\r\n")
elif path.startswith("ARC-"):  # ADR-0023: archives built here
    import base64, io, zipfile
    out = io.BytesIO()
    with zipfile.ZipFile(out, "w", zipfile.ZIP_LZMA if path == "ARC-EICAR" else zipfile.ZIP_DEFLATED) as z:
        if path == "ARC-EICAR":
            z.writestr("note.txt", b"X5O!P%@AP[4\\PZX54(P^)7CC)7}$" + b"EICAR-STANDARD-ANTIVIRUS-TEST-FILE!$H+H*")
        elif path == "ARC-BOMB":
            z.writestr("zeros.bin", bytes(300 << 20))
        else:
            z.writestr("claude-run.exe", b"MZ claude")
    zipped = bytearray(out.getvalue())
    if path == "ARC-PASS":  # the password flag in both headers
        zipped[6] |= 1
        zipped[zipped.find(b"PK\x01\x02") + 8] |= 1
    data = (b"Subject: claude-verify archive\r\nFrom: <" + sender.encode() + b">\r\nMIME-Version: 1.0\r\n"
            b"Content-Type: application/zip; name=claude.zip\r\nContent-Disposition: attachment; filename=claude.zip\r\n"
            b"Content-Transfer-Encoding: base64\r\n\r\n" + base64.encodebytes(bytes(zipped)).replace(b"\n", b"\r\n"))
else:
    data = open(path, "rb").read()
data = data.replace(b"Subject: ", b"Subject: " + tag.encode() + b" ", 1)
s = smtplib.SMTP(host, int(__import__("os").environ["PORT_IN"]), timeout=90)
s.ehlo("verify.example.org")
s.mail(sender)
code, _ = s.rcpt(rcpt)
res = "-"
if code < 300:
    res, _ = s.data(data)
s.quit()
print(code, res)
PY
}
in_queue() { postqueue -j 2>/dev/null | grep -c -- "$1"; }
sqlv() {  # sqlv "QUERY with :'nonce' :'a'" A → single value
  echo "$1" | runuser -u mkmg -- psql -qtA -d mkmg -v nonce="$NONCE%" -v a="${2:-}" -v b="${3:-}" 2>/dev/null
}
q_items() { sqlv "select count(*) from quarantine_items q join messages m using (gw_id) where m.env_from like :'nonce' and q.kind = :'a' and q.state = :'b';" "$1" "$2"; }
q_id() { sqlv "select q.id from quarantine_items q join messages m using (gw_id) where m.env_from like :'nonce' and q.kind = :'a' order by q.id limit 1;" "$1"; }
q_path() { sqlv "select q.path from quarantine_items q join messages m using (gw_id) where m.env_from like :'nonce' and q.kind = :'a' order by q.id limit 1;" "$1"; }
hits() { sqlv "select count(*) from rule_hits h join messages m using (gw_id) where m.env_from like :'nonce' and h.rule_name = :'a';" "$1"; }
actions() { sqlv "select count(*) from actions_log l join messages m using (gw_id) where m.env_from like :'nonce' and l.action = :'a';" "$1"; }
hit_of() { sqlv "select count(*) from rule_hits h join messages m using (gw_id) where m.env_from = :'a' and h.rule_name = :'b';" "$1" "$2"; }
OURDOM="$DOMAIN"
IP=$(hostname -I | awk '{print $1}')  # the LAN address: a sender from outside for the checks
# the console: two accounts of this run, deleted by the cleanup
CB="https://127.0.0.1:$CONSOLE_PORT"
CPW=$(head -c 18 /dev/urandom | base64 | tr -d '/+=')
for role in admin audit; do
  # it may be left by an earlier run on a host without an administrator of its own: the last one cannot be deleted
  echo "$CPW" | $MKMG users add "claude-verify-$role" --role "$role" --password-stdin --actor claude-verify >/dev/null 2>&1 \
    || echo "$CPW" | $MKMG users passwd "claude-verify-$role" --password-stdin --actor claude-verify >/dev/null
done
c_login() { curl -sk -c "$1" -b "$1" -o /dev/null -w '%{http_code}' --data-urlencode "name=$2" --data-urlencode "password=$3" -d lang=en "$CB/login"; }
csrf_of() { curl -sk -b "$1" "$CB$2" | grep -o 'name="csrf" value="[^"]*"' | tail -1 | sed 's/.*value="//;s/"$//'; }
SNAP_ON=0  # from here on settings change

echo "== listeners"
for p in "$PORT_IN" "$PORT_OUT" 10040 "$PORT" "$CONSOLE_PORT" 2526 5353 3310 783; do ss -Hltn "sport = :$p" | grep -q . && ok "port $p listening" || bad "port $p not listening"; done

sb=$(postconf -P 2>/dev/null | awk '$1 ~ /^mkmg-(in|out|learn)\/unix\/soft_bounce$/ && $3 == "yes"' | wc -l)
[[ "$sb" -eq 3 ]] && ok "all 3 pipes to mkmg keep the message when the command fails (soft_bounce)" || bad "soft_bounce on $sb of 3 pipes"

echo "== inbound to an existing mailbox → sink, X-MKMG-ID, DB direction=in"
r=$(smtp "$PORT_IN" "$FROM" "$RCPT" "$NONCE-in"); [[ "$r" == "250 250" ]] && ok "accepted ($r)" || bad "inbound: $r"
if f=$(sink_file "$NONCE-in"); then
  g=$(gw_of "$f"); [[ -n "$g" ]] && ok "delivered to sink with $g" || bad "no X-MKMG-ID in $f"
  sleep 2  # the "status=sent" log line follows the sink's 250
  t=$($MKMG trace "$g" 2>/dev/null)
  grep -q '"direction": "in"' <<<"$t" && grep -q '"outcome": "delivered"' <<<"$t" && grep -q '"check": "antivirus"' <<<"$t" && ok "trace: in, delivered, verdicts" || bad "trace: $t"
  grep -q 'relay=127.0.0.1\[127.0.0.1\]:2526' <<<"$t" && ok "trace shows delivery to the sink" || bad "trace has no delivery line"
else bad "inbound not in the sink after 60 s"; fi

echo "== ADR-0043: recipients that are not in AD are refused only by a rule"
rcpt() {  # the answer to RCPT; no message is sent
  python3 -I - "$PORT_IN" "$FROM" "$1" <<'PY'
import smtplib, sys
s = smtplib.SMTP("127.0.0.1", int(sys.argv[1]), timeout=60)
s.ehlo("verify.example.org"); s.mail(sys.argv[2]); c, text = s.rcpt(sys.argv[3]); print(c, text.decode(errors="replace").split()[0] if c != 250 else "ok"); s.rset(); s.quit()
PY
}
ad_rule_set() {  # true|false; waits until the policy service has read it
  /opt/mkmg/current/venv/bin/python -I - "$ADR_BAK" "$1" > "$ADR_BAK.new" <<'PY'
import sys, yaml
d = yaml.safe_load(open(sys.argv[1], encoding="utf-8"))
[r.update(enabled=sys.argv[2] == "true") for r in d["rules"] if r["name"] == "Unknown recipients"]
print(yaml.safe_dump(d, allow_unicode=True, sort_keys=False))
PY
  $MKMG rules import "$ADR_BAK.new" --apply --actor claude-verify >/dev/null; sleep 7
}
ad_newer() {  # the next download: from AD, or its trace in the database on a host without AD
  sleep 1; if [[ -n "$ORIG_AD_SERVERS" ]]; then $MKMG ad sync >/dev/null; else sqlv "update ad_sync_state set last_ok_at = now() where id = 1;"; fi
}
ADR_BAK=$(mktemp); $MKMG rules export > "$ADR_BAK"; NOBODY="$NONCE-nobody@$DOMAIN"
if [[ -n "$ORIG_AD_SERVERS" ]]; then $MKMG ad sync >/dev/null && ok "ad sync: $($MKMG ad status | tr -d '\n ' )" || bad "ad sync failed"
elif [[ $(sqlv "select count(*) from ad_addresses;") != 0 ]]; then
  echo "SKIP  AD is not connected, but its list is still in the database: not touched"
else  # no AD on this host: a list of one mailbox stands for the download
  AD_WAS=$(sqlv "select coalesce(last_ok_at::text, '') || '|' || address_count from ad_sync_state where id = 1;"); AD_FAKE=1
  sqlv "update ad_sync_state set last_ok_at = null where id = 1;"
  ad_rule_set true; c=$(rcpt "$NOBODY"); [[ "$c" == "250 ok" ]] && ok "the rule is on, AD is not connected: nobody is refused" || bad "no AD list: $c"
  sqlv "insert into ad_addresses (address, synced_at) values (lower(:'a'), now());" "$RCPT"
  sqlv "insert into ad_sync_state (id, last_ok_at, address_count) values (1, now(), 1) on conflict (id) do update set last_ok_at = now(), address_count = 1;"
fi
if [[ -n "$ORIG_AD_SERVERS" ]] || ((AD_FAKE)); then
ad_rule_set false; c=$(rcpt "$NOBODY"); [[ "$c" == "250 ok" ]] && ok "the rule is off: an unknown address is accepted" || bad "rule off: $c"
ad_rule_set true
c=$(rcpt "$NOBODY"); c2=$(rcpt "$RCPT"); [[ "$c $c2" == "450 4.2.0 250 ok" ]] && ok "the rule is on: unknown, first time: 450, a mailbox: 250" || bad "rule on, first time: $c, mailbox: $c2"
ad_newer; c=$(rcpt "$NOBODY"); c2=$(rcpt "$RCPT"); [[ "$c $c2" == "550 5.1.1 250 ok" ]] && ok "after the next download: 550, a mailbox: 250" || bad "after download: $c, mailbox: $c2"
if [[ -z "$ORIG_AD_SERVERS" ]]; then
  sqlv "update ad_sync_state set last_ok_at = now() - interval '30 hours' where id = 1;"
  c=$(rcpt "$NOBODY"); c2=$(rcpt "$RCPT"); [[ "$c $c2" == "450 4.4.3 250 ok" ]] && ok "the list is out of date: 450, never 550; a mailbox: 250" || bad "old list: $c, mailbox: $c2"
  ad_fake_off
fi
fi
$MKMG rules import "$ADR_BAK" --apply --actor claude-verify >/dev/null && $MKMG rules export | cmp -s - "$ADR_BAK" && ok "rules restored after the AD rule" || bad "rules restore after the AD rule"
rm -f "$ADR_BAK" "$ADR_BAK.new"; sleep 6
echo "== foreign domain on port 25 → refused (no open relay)"
r=$(smtp "$PORT_IN" "$FROM" "$NONCE@example.net" "$NONCE-x"); [[ "$r" == 5* ]] && ok "relay denied: $r" || bad "relay: $r"

echo "== outbound via 26 from a trusted network → sink, direction=out"
r=$(smtp "$PORT_OUT" "$RCPT" "$NONCE-out@example.net" "$NONCE-out"); [[ "$r" == "250 250" ]] && ok "accepted ($r)" || bad "outbound: $r"
if f=$(sink_file "$NONCE-out"); then
  g=$(gw_of "$f"); $MKMG trace "$g" --db-only | grep -q '"direction": "out"' && ok "outbound $g direction=out" || bad "outbound trace"
else bad "outbound not in the sink after 60 s"; fi

echo "== AD unavailable → download refused, previous list keeps serving (existing mailbox accepted)"
$MKMG settings set ad.servers claude-unreachable.invalid --actor claude-verify >/dev/null
$MKMG ad sync >/dev/null 2>&1 && bad "sync against an unreachable DC reported ok" || ok "sync against an unreachable DC refused"
r=$(smtp "$PORT_IN" "$FROM" "$RCPT" "$NONCE-adown"); [[ "$r" == "250 250" ]] && ok "AD down, known mailbox accepted" || bad "AD down: $r"
sink_file "$NONCE-adown" >/dev/null && ok "AD-down message delivered" || bad "AD-down message missing"
$MKMG settings set ad.servers "$ORIG_AD_SERVERS" --actor claude-verify >/dev/null
[[ "$(setting ad.servers)" == "$ORIG_AD_SERVERS" ]] && ok "ad.servers restored" || bad "ad.servers NOT restored"
if [[ -n "$ORIG_AD_SERVERS" ]]; then $MKMG ad sync >/dev/null && ok "sync after restore ok" || bad "sync after restore failed"; fi
echo "== database down → 450 at RCPT, filter defers (75)"
# our timers want the database and would start it again in the middle: masked meanwhile
systemctl mask --runtime postgresql 2>/dev/null; systemctl stop postgresql; sleep 7
r=$(smtp "$PORT_IN" "$FROM" "$RCPT" "$NONCE-x"); [[ "$r" == 450* ]] && ok "DB down: $r" || bad "DB down: $r"
printf 'Subject: %s\n\nx\n' "$NONCE-direct" | runuser -u mkmg -- $MKMG filter --direction in --queue-id CLAUDEVERIFY \
  -f "$FROM" -- "$RCPT"; rc=$?
[[ $rc -eq 75 ]] && ok "filter with DB down exits 75 (message stays queued)" || bad "filter rc=$rc"
systemctl unmask --runtime postgresql 2>/dev/null; systemctl start postgresql
for _ in $(seq 1 30); do runuser -u postgres -- psql -qtAc 'select 1' >/dev/null 2>&1 && break; sleep 1; done
sleep 6
r=$(smtp "$PORT_IN" "$FROM" "$RCPT" "$NONCE-after"); [[ "$r" == "250 250" ]] && ok "after DB start accepted again" || bad "after DB: $r"
sink_file "$NONCE-after" >/dev/null && ok "post-recovery message delivered" || bad "post-recovery message missing"

echo "== stage 3: rules loaded (starter set)"
n=$($MKMG rules list 2>/dev/null | grep -c ' Virus |'); [[ "$n" -ge 1 ]] && ok "rule set has the Virus rule" || bad "no Virus rule (mkmg rules list)"

echo "== stage 3: spam high (GTUBE) → blocked, not delivered"
r=$(send_file 127.0.0.1 "$FROM" "$RCPT" "$TESTDATA/gtube.eml" "$NONCE-gtube"); [[ "$r" == "250 250" ]] && ok "GTUBE accepted" || bad "GTUBE: $r"
for _ in $(seq 1 60); do [[ $(hits "Spam high") -ge 1 ]] && break; sleep 1; done
[[ $(hits "Spam high") -eq 1 ]] && ok "rule Spam high hit" || bad "Spam high hits: $(hits "Spam high")"
grep -rlq -- "$NONCE-gtube" "$SINK" && bad "blocked GTUBE reached the sink" || ok "GTUBE not delivered"

echo "== stage 3–4: virus (EICAR) → virus quarantine, broken MIME → attachment quarantine"
r=$(send_file 127.0.0.1 "$FROM" "$RCPT" EICAR "$NONCE-eicar"); [[ "$r" == "250 250" ]] && ok "EICAR accepted" || bad "EICAR: $r"
r=$(send_file 127.0.0.1 "$FROM" "$RCPT" "$TESTDATA/broken-mime.eml" "$NONCE-broken"); [[ "$r" == "250 250" ]] && ok "broken MIME accepted" || bad "broken: $r"
for _ in $(seq 1 60); do [[ $(q_items virus held) -ge 1 && $(q_items attachment held) -ge 1 ]] && break; sleep 1; done
[[ $(q_items virus held) -eq 1 ]] && ok "virus quarantine: 1" || bad "virus quarantine: $(q_items virus held)"
[[ $(q_items attachment held) -eq 1 ]] && ok "attachment quarantine: 1 (broken MIME)" || bad "attachment quarantine: $(q_items attachment held)"
grep -rlq -- "$NONCE-eicar\|$NONCE-broken" "$SINK" && bad "quarantined message reached the sink" || ok "quarantined messages not delivered"
vpath=$(q_path virus); [[ -f "$vpath" ]] && ! grep -q 'EICAR-STANDARD' "$vpath" && ok "quarantine file encrypted ($(stat -c %U:%a "$vpath"))" \
  || bad "quarantine file missing or readable: $vpath"
vid=$(q_id virus)
$MKMG quarantine release "$vid" >/dev/null 2>&1 && bad "virus released without --virus-confirmed" || ok "virus not released without the flag"

echo "== stage 3: dangerous attachment → removed, original in the attachment quarantine"
#needs: stage 3–4
r=$(send_file 127.0.0.1 "$FROM" "$RCPT" EXE "$NONCE-exe"); [[ "$r" == "250 250" ]] && ok "message with .exe accepted" || bad "exe: $r"
if f=$(sink_file "$NONCE-exe"); then
  grep -q 'removed by the mail gateway' "$f" && ! grep -q 'TVqQAAMAAAAEAAAA' "$f" && ok "attachment replaced by a notice" || bad "attachment not removed"
else bad "message with .exe not in the sink"; fi
[[ $(q_items attachment held) -eq 2 ]] && ok "attachment quarantine: 2 (original of the .exe message)" || bad "attachment quarantine: $(q_items attachment held)"

echo "== ADR-0023: archives (what is inside, a password, a bomb, a virus ClamAV does not see in LZMA)"
#needs: dangerous attachment
for k in EXE:clean PASS:encrypted BOMB:partial; do
  r=$(send_file 127.0.0.1 "$FROM" "$RCPT" "ARC-${k%%:*}" "$NONCE-arc${k%%:*}"); [[ "$r" == "250 250" ]] || bad "archive ${k%%:*}: $r"
  if f=$(sink_file "$NONCE-arc${k%%:*}"); then
    h=$(sed -n 's/^X-MKMG-Archive: //p' "$f" | tr -d '\r'); v=$(sed -n 's/^X-MKMG-Virus: //p' "$f" | tr -d '\r')
    [[ "$h" == "${k##*:}" ]] && ok "archive ${k%%:*}: delivered, X-MKMG-Archive: $h" || bad "archive ${k%%:*}: '$h', expected ${k##*:}"
    want=clean; [[ "$h" == clean ]] || want=partial
    [[ "$v" == "$want" ]] && ok "archive ${k%%:*}: antivirus $v" || bad "archive ${k%%:*}: antivirus '$v', expected $want"
  else bad "archive ${k%%:*} not in the sink"; fi
done
n=$(sqlv "select count(*) from verdicts v join messages m using (gw_id) where m.env_from like :'nonce' and v.source = 'archive' and v.detail like '%claude-run.exe%';")
((n == 2)) && ok "the files inside are in the verdict" || bad "files inside: $n verdicts"
r=$(send_file 127.0.0.1 "$FROM" "$RCPT" ARC-EICAR "$NONCE-arcvirus"); [[ "$r" == "250 250" ]] || bad "archive EICAR: $r"
for _ in $(seq 1 60); do [[ $(q_items virus held) -ge 2 ]] && break; sleep 1; done
[[ $(q_items virus held) -eq 2 ]] && ok "EICAR in an LZMA zip: virus quarantine" || bad "EICAR in an LZMA zip: virus quarantine $(q_items virus held)"
grep -rlq -- "$NONCE-arcvirus" "$SINK" && bad "EICAR in an LZMA zip reached the sink" || ok "EICAR in an LZMA zip not delivered"

r=$(send_file 127.0.0.1 "$FROM" "$RCPT" BADNAME "$NONCE-badname"); [[ "$r" == "250 250" ]] || bad "unreadable attachment name: $r"
for _ in $(seq 1 60); do [[ $(q_items attachment held) -ge 3 && $(in_queue "$NONCE") -eq 0 ]] && break; sleep 1; done
[[ $(q_items attachment held) -eq 3 && $(in_queue "$NONCE") -eq 0 ]] && ok "unreadable attachment name: quarantined, not waiting in the queue" \
  || bad "unreadable attachment name: held $(q_items attachment held), in queue $(in_queue "$NONCE")"

echo "== stage 4: spam quarantine and release (thresholds 0 for one message from an outside address)"
$MKMG settings set spam.threshold_low 0 --actor claude-verify >/dev/null && $MKMG settings set spam.threshold_mid 0 --actor claude-verify >/dev/null \
  || bad "thresholds not lowered"
# from the LAN address (no ALL_TRUSTED bonus) and a sender domain without SPF: the score is >= 0
r=$(send_file "$IP" "$NONCE@example.invalid" "$RCPT" "$TESTDATA/clean.eml" "$NONCE-spamq"); [[ "$r" == "250 250" ]] && ok "message accepted" || bad "spamq: $r"
for _ in $(seq 1 60); do [[ $(q_items spam held) -ge 1 ]] && break; sleep 1; done
restore_thresholds
[[ $(q_items spam held) -eq 1 ]] && ok "spam quarantine: 1" || bad "spam quarantine: $(q_items spam held)"
grep -rlq -- "$NONCE-spamq" "$SINK" && bad "quarantined spam reached the sink" || ok "quarantined spam not delivered"
sid=$(q_id spam)
$MKMG quarantine release "$sid" >/dev/null && ok "released item $sid" || bad "release failed"
f=$(sink_file "$NONCE-spamq") && grep -q '^X-MKMG-Released:' "$f" && ok "released copy in the sink" || bad "released copy missing"
[[ $(q_items spam released) -eq 1 ]] && ok "item state released" || bad "item not released"
[[ $(actions release) -eq 1 ]] && ok "actions_log: release recorded" || bad "actions_log release: $(actions release)"

echo "== stage 4b: daily report (systemd unit) and release by its link (web unit)"
#needs: stage 4: 
$MKMG settings set spam.threshold_low 0 --actor claude-verify >/dev/null && $MKMG settings set spam.threshold_mid 0 --actor claude-verify >/dev/null
r=$(send_file "$IP" "$NONCE@example.invalid" "$RCPT" "$TESTDATA/clean.eml" "$NONCE-spamlink"); [[ "$r" == "250 250" ]] && ok "second message accepted" || bad "spamlink: $r"
for _ in $(seq 1 60); do [[ $(q_items spam held) -ge 1 ]] && break; sleep 1; done
restore_thresholds
$MKMG settings set quarantine.public_url "https://quarantine.example.local" --actor claude-verify >/dev/null
$MKMG settings set quarantine.link_login on --actor claude-verify >/dev/null
# ADR-0026: two records older than any term, one of them with a message held in the quarantine
runuser -u mkmg -- psql -qtA -d mkmg -v ON_ERROR_STOP=1 -v nonce="$NONCE" -v a="gw-vold$$" -v b="gw-vheld$$" <<'SQL' >/dev/null || bad "old records not prepared"
insert into messages (gw_id, received_at, port, direction, env_from, outcome)
  select g, now() - interval '4000 days', 25, 'in', :'nonce' || '-old@example.org', 'delivered' from unnest(array[:'a', :'b']) g;
insert into recipients (gw_id, address, status) select g, :'nonce' || '-old@example.local', 'delivered' from unnest(array[:'a', :'b']) g;
insert into quarantine_items (gw_id, recipient, kind, path, subject, sender, created_at, expires_at, state, reported_at)
  values (:'b', :'nonce' || '-old@example.local', 'attachment', '/var/lib/mkmg/quarantine/claude-verify-none', '', '',
          now() - interval '4000 days', now() + interval '1 day', 'held', now());
SQL
systemctl start mkmg-quarantine.service && ok "mkmg-quarantine.service ran" || bad "mkmg-quarantine.service failed"
n=$(sqlv "select string_agg(m.gw_id, ',') || '/' || (select count(*) from recipients where address = :'a') from messages m where m.env_from = :'b';" "$NONCE-old@example.local" "$NONCE-old@example.org")
[[ "$n" == "gw-vheld$$/1" ]] && ok "an old record is deleted, one with a message in the quarantine stays" || bad "old records left: '$n'"
runuser -u mkmg -- psql -qtA -d mkmg -v a="gw-vold$$" -v b="gw-vheld$$" <<<"delete from messages where gw_id in (:'a', :'b');" >/dev/null
# ADR-0040: the letters go at the time from the settings, not before it and only once
systemctl is-enabled --quiet mkmg-qreport.timer && systemctl is-active --quiet mkmg-qreport.timer \
  && ok "mkmg-qreport.timer enabled and active" || bad "mkmg-qreport.timer not active"
qr_letters() { grep -l '^Subject: Quarantine report' /dev/null $(grep -rl -- "$NONCE-spamlink" "$SINK" 2>/dev/null) 2>/dev/null; }
qr_at=$(( ($(date +%s) / 60 + 2) * 60 )); qr_zone=$(setting rules.timezone)
qr_set "on|mon tue wed thu fri sat sun|$(TZ="$qr_zone" date -d "@$qr_at" +%H:%M)|new"
systemctl start mkmg-qreport.service; sleep 2; n=$(qr_letters | wc -l)
[[ "$n" == 0 ]] && ok "quarantine report: nothing goes before its time" || bad "quarantine report: $n letters before the time"
while (($(date +%s) <= qr_at)); do sleep 1; done
systemctl start mkmg-qreport.service && ok "mkmg-qreport.service ran" || bad "mkmg-qreport.service failed"
rep=""
for _ in $(seq 1 60); do rep=$(qr_letters | head -1); [[ -n "$rep" ]] && break; sleep 1; done
[[ -n "$rep" ]] && ok "quarantine report in the sink" || bad "no quarantine report"
systemctl start mkmg-qreport.service; sleep 3; n=$(qr_letters | wc -l)
[[ "$n" == 1 ]] && ok "quarantine report: one letter for one time" || bad "quarantine report: $n letters"
[[ "$(date -d "$(cat /var/lib/mkmg/quarantine-report 2>/dev/null)" +%s 2>/dev/null)" == "$qr_at" ]] \
  && ok "quarantine report: the time is marked as done" || bad "quarantine report: mark '$(cat /var/lib/mkmg/quarantine-report 2>&1)'"
qr_set "$ORIG_QR"
# the report also lists what earlier runs left in the quarantine: only the link of this run's message is used
token=$(grep -A6 -- "$NONCE-spamlink" "$rep" 2>/dev/null | grep -o 'https://quarantine.example.local/quarantine/[^ ]*' | head -1 | sed 's#.*/quarantine/##')
OPEN_LINK=$(grep -o 'https://quarantine.example.local/quarantine/open/[^ ]*' "$rep" 2>/dev/null | head -1 | tr -d '\r' | sed 's#https://quarantine.example.local##')
grep -q '^Content-Type: text/html' "$rep" 2>/dev/null && ok "the report has an HTML part" || bad "no HTML part in the report"
code=$(curl -s -o /dev/null -w '%{http_code}' "http://127.0.0.1:$PORT/quarantine/$token")
[[ "$code" == 200 ]] && ok "link page opens (GET 200)" || bad "link page: $code"
[[ $(q_items spam held) -eq 1 ]] && ok "GET changed nothing" || bad "GET changed the item"
code=$(curl -s -o /dev/null -w '%{http_code}' -X POST --data 'action=release' "http://127.0.0.1:$PORT/quarantine/$token")
[[ "$code" == 200 ]] && ok "release by link (POST 200, web unit)" || bad "release by link: $code"
for _ in $(seq 1 60); do
  n=$(grep -l '^X-MKMG-Released:' $(grep -rl -- "$NONCE-spamlink" "$SINK") 2>/dev/null | wc -l); ((n >= 1)) && break; sleep 1
done
[[ "$n" -eq 1 ]] && ok "released copy (by link) in the sink" || bad "released by link copies: $n"
[[ $(q_items spam released) -eq 2 ]] && ok "both spam items released" || bad "released items: $(q_items spam released)"

echo "== stage 2: DKIM forgery → dkim=fail, delivered"
send_file 127.0.0.1 "$FROM" "$RCPT" "$TESTDATA/dkim-bad.eml" "$NONCE-dkim" >/dev/null
f=$(sink_file "$NONCE-dkim") && grep -q '^X-MKMG-DKIM: fail' "$f" && ok "DKIM forgery: fail" || bad "DKIM forgery verdict"

echo "== stage 2: SPF fail from an outside address → 550 during SMTP"
r=$(send_file "$IP" "$NONCE@example.com" "$RCPT" "$TESTDATA/clean.eml" "$NONCE-spf"); [[ "$r" == 550* ]] && ok "SPF fail: $r" || bad "SPF fail: $r"

echo "== SMTP smuggling: a lone LF before the dot does not end a message (CVE-2023-51764)"
# "none": no answer until the real end. An answer means a second message can hide in the text of the first.
# With "end" the last message is then ended as it should be: the 250 shows that the server was really waiting.
smuggle() {  # SOURCE PORT FROM RCPT [end]
  python3 -I - "$@" <<'PY'
import smtplib, socket, sys
host, port, sender, rcpt = sys.argv[1:5]
ends = (b"\n.\r\n", b"\n.\n", b"\r\n.\n")
out = []
for end in ends:
    s = smtplib.SMTP(host, int(port), timeout=60, source_address=(host, 0))
    s.ehlo("verify.example.org")
    codes = [s.mail(sender)[0], s.rcpt(rcpt)[0], s.docmd("DATA")[0]]
    if codes != [250, 250, 354]:
        out.append("not-sent:" + "/".join(map(str, codes))); s.close(); continue
    s.sock.sendall(b"Subject: " + sender.encode() + b" claude-verify smuggling\r\n\r\nfirst" + end)
    s.sock.settimeout(8)
    try:
        out.append(s.sock.recv(200).decode().split(" ")[0] or "closed")
    except socket.timeout:
        out.append("none")
        if end is ends[-1] and sys.argv[5:] == ["end"]:
            s.sock.settimeout(60); s.sock.sendall(b"last\r\n.\r\n"); out.append(s.sock.recv(200).decode().split(" ")[0])
    s.close()  # without the real end nothing is accepted
print(*out)
PY
}
r=$(smuggle "$IP" "$PORT_IN" "$NONCE-smug@example.invalid" "$RCPT" end 2>&1 | tail -1)
[[ "$r" == "none none none 250" ]] && ok "inbound port: $r" || bad "inbound port, expected none none none 250: $r"
r=$(smuggle 127.0.0.1 "$PORT_OUT" "$RCPT" "$NONCE-smug@example.net" 2>&1 | tail -1)
[[ "$r" == "none none none" ]] && ok "outbound port, our own servers: $r" || bad "outbound port, expected none none none: $r"

echo "== ADR-0020: refusals on receipt reach the Tracking Center (journal → rejects, every minute)"
#needs: SPF fail from an outside
systemctl is-enabled --quiet mkmg-rejects.timer && systemctl is-active --quiet mkmg-rejects.timer \
  && ok "mkmg-rejects.timer enabled and active" || bad "mkmg-rejects.timer not active"
n=0
for _ in $(seq 1 15); do
  systemctl start mkmg-rejects.service >/dev/null 2>&1
  n=$(sqlv "select count(*) from rejects where sender = :'a' and service = 'in' and code like '550 5.7.23%';" "$NONCE@example.com")
  ((n >= 1)) && break; sleep 2
done
((n == 1)) && ok "SPF refusal in the Tracking Center table (rejects: $n)" || bad "SPF refusal in rejects: $n"
r=$(runuser -u mkmg -- /opt/mkmg/current/venv/bin/python - "$NONCE@example.com" 2>&1 <<'PY'
# ADR-0024: the summary and the reason filter on the real database give the same refusal
import sys
from datetime import UTC, datetime, timedelta
from zoneinfo import ZoneInfo

from sqlalchemy.orm import Session

from gw import config
from gw.db.engine import make_engine
from gw.web import reject_stats, tracking_rejects

now = datetime.now(UTC)
t0 = now - timedelta(days=1)
with Session(make_engine(config.load().database_url)) as s:
    total = reject_stats.summary(s, t0, now, "in")
    days = reject_stats.daily(s, t0, now, "in", ZoneInfo("Europe/Moscow"))
    rows = tracking_rejects.query(s, t0, now, sys.argv[1], "", "", 10, reason="spf")
whole = total["final"] + total["temporary"]
same = whole == sum(n for _k, n in total["kinds"]) == sum(d["total"] for d in days)
print("ok" if same and dict(total["kinds"]).get("spf") and len(rows) == 1 else f"{total} {days} {rows}")
PY
)
[[ "$r" == ok ]] && ok "refusal summary: reasons and days add up, SPF found by reason" || bad "refusal summary: $r"
st=$(systemctl show -p Result --value mkmg-rejects.service)
[[ "$st" == success ]] && ok "mkmg-rejects.service result: $st" || bad "mkmg-rejects.service result: $st"

echo "== ADR-0020: below the refusal score the filter asks the blocklists itself (verdict dnsbl)"
$MKMG settings set dnsbl.threshold 5 --actor claude-verify >/dev/null \
  && $MKMG settings set dnsbl.sites 'zen.spamhaus.org=127.0.0.[2..11]*3' --actor claude-verify >/dev/null \
  && $MKMG settings set dnsbl.mark_threshold 1 --actor claude-verify >/dev/null && $MKMG postfix apply >/dev/null \
  || bad "DNSBL settings for the filter not set"
r=$(send_file "$IP" "$NONCE-bl@example.invalid" "$RCPT" "$TESTDATA/clean.eml" "$NONCE-dnsbl")
[[ "$r" == "250 250" ]] && ok "accepted below the refusal score" || bad "dnsbl message: $r"
if f=$(sink_file "$NONCE-dnsbl"); then
  h=$(sed -n 's/^X-MKMG-DNSBL: //p' "$f" | head -1)
  # a LAN address is in no list: clean, or error when the list refuses this resolver (127.255.255.x)
  [[ "$h" == clean* || "$h" == error* ]] && ok "X-MKMG-DNSBL: $h (the filter asked through its resolver)" \
    || bad "X-MKMG-DNSBL: '$h'"
else bad "dnsbl message not in the sink"; fi
v=$(sqlv "select v.result from verdicts v join messages m using (gw_id) where m.env_from = :'a' and v.source = 'dnsbl';" "$NONCE-bl@example.invalid")
[[ "$v" == clean || "$v" == error ]] && ok "verdict dnsbl stored: $v" || bad "verdict dnsbl: '$v'"
$MKMG settings set dnsbl.mark_threshold "$ORIG_DNSBL_M" --actor claude-verify >/dev/null
$MKMG settings set dnsbl.sites "$ORIG_DNSBL" --actor claude-verify >/dev/null
$MKMG settings set dnsbl.threshold "$ORIG_DNSBL_T" --actor claude-verify >/dev/null
$MKMG postfix apply >/dev/null

#== a check is down: clamd, SpamAssassin
for svc in mkmg-clamd spamassassin; do
  echo "== stage 2: $svc down → message waits in the queue, delivered after recovery"
  systemctl stop "$svc"
  r=$(send_file 127.0.0.1 "$FROM" "$RCPT" "$TESTDATA/clean.eml" "$NONCE-$svc"); [[ "$r" == "250 250" ]] && ok "accepted while $svc down" || bad "$svc down: $r"
  sleep 8
  [[ $(in_queue "$NONCE") -eq 1 ]] && ok "waiting in the queue" || bad "in queue: $(in_queue "$NONCE")"
  grep -rlq -- "$NONCE-$svc" "$SINK" && bad "delivered without the $svc check" || ok "not delivered without the check"
  systemctl start "$svc"
  for _ in $(seq 1 300); do ss -Hltn "sport = :$([[ $svc == mkmg-clamd ]] && echo 3310 || echo 783)" | grep -q . && break; sleep 1; done
  postqueue -f
  sink_file "$NONCE-$svc" >/dev/null && ok "delivered after $svc recovery" || bad "not delivered after $svc recovery"
done

echo "== stage 5: console (HTTPS): sign-in, menu, roles, a rule made in the web changes mail"
#needs: stage 4b
CJ=$(mktemp); CJA=$(mktemp)
[[ $(curl -sk -o /dev/null -w '%{http_code}' "$CB/health") == 200 ]] && ok "console /health over HTTPS" || bad "console /health"
[[ $(curl -s -o /dev/null -w '%{http_code}' "http://127.0.0.1:$CONSOLE_PORT/health" 2>/dev/null) != 200 ]] && ok "no plain HTTP on the console port" || bad "console answers plain HTTP"
[[ $(c_login "$CJ" claude-verify-admin wrong-password-x) == 401 ]] && ok "wrong password refused (401)" || bad "wrong password not refused"
[[ $(c_login "$CJ" claude-verify-admin "$CPW") == 303 ]] && ok "administrator signs in" || bad "admin sign-in"
page=$(curl -sk -b "$CJ" "$CB/dashboard")
grep -q '>Mail Filter<' <<<"$page" && grep -q '>Who Objects<' <<<"$page" && grep -q '>Tracking Center<' <<<"$page" \
  && grep -q '>Spam Scores<' <<<"$page" && ok "left menu: the tree" || bad "menu is not the tree"
T=$(csrf_of "$CJ" /objects/who)
loc=$(curl -sk -b "$CJ" -o /dev/null -w '%{redirect_url}' -d "csrf=$T" --data-urlencode "name=$NONCE-who" "$CB/objects/who")
gid=$(sed -n 's#.*/objects/who/\([0-9]*\).*#\1#p' <<<"$loc")
curl -sk -b "$CJ" -o /dev/null -d "csrf=$T" -d action=add_item -d type=email --data-urlencode "value=$NONCE-web@example.org" "$CB/objects/who/$gid"
# ADR-0019, ADR-0028: the rule is created empty and off; its blocks are saved together by one Save
loc=$(curl -sk -b "$CJ" -o /dev/null -w '%{redirect_url}' -d "csrf=$T" -d action=create --data-urlencode "name=$NONCE-rule" \
  -d direction=in "$CB/rules")
rid=$(sed -n 's#.*[?&]id=\([0-9]*\).*#\1#p' <<<"$loc")
[[ -n "$rid" ]] && ok "rule created in the web (empty)" || bad "rule create: '$loc'"
rule_save() {  # version, then more fields
  local ver=$1; shift
  curl -sk -b "$CJ" -o /dev/null -w '%{http_code}' -d "csrf=$T" -d action=save -d "id=$rid" -d "version=$ver" \
    --data-urlencode "name=$NONCE-rule" -d direction=in --data-urlencode "from[]=$NONCE-who" "$@" "$CB/rules"
}
c1=$(rule_save 1 -d "actions[]=block"); c2=$(rule_save 1 -d enabled=1 -d "actions[]=accept"); c3=$(rule_save 2 -d "actions[]=block" -d "actions[]=drop")
[[ "$c1 $c2 $c3" == "303 400 400" ]] && ok "From and the final action saved in one step; a stale page and a second final action refused" || bad "rule save: $c1 $c2 $c3"
order=(-d "order[]=$rid"); for i in $(sqlv "select id from rules where id <> $rid order by priority desc, name;"); do order+=(-d "order[]=$i"); done
c4=$(curl -sk -b "$CJ" -o /dev/null -w '%{http_code}' -d "csrf=$T" -d action=order "${order[@]}" "$CB/rules")
c5=$(rule_save 2 -d enabled=1 -d "actions[]=block")
[[ "$c5" == 303 && $(sqlv "select enabled from rules where id = $rid;") == t ]] && ok "new rule was off, turned on" || bad "rule on: $c5"
[[ "$c4" == 303 && $(sqlv "select name from rules order by priority desc, name limit 1;") == "$NONCE-rule" ]] && ok "rule dragged to the top" || bad "rule order: $c4"
body=$(sqlv "select body::text from rules where id = $rid;")
grep -q "$NONCE-who" <<<"$body" && grep -q '"block"' <<<"$body" && [[ $(sqlv "select version from rules where id = $rid;") == 3 ]] \
  && ok "rule keeps From and the action by name, version 3" || bad "rule body: $body"
[[ $(c_login "$CJA" claude-verify-audit "$CPW") == 303 ]] && ok "auditor signs in" || bad "auditor sign-in"
TA=$(csrf_of "$CJA" /rules)
code=$(curl -sk -b "$CJA" -o /dev/null -w '%{http_code}' -d "csrf=$TA" -d action=create --data-urlencode "name=$NONCE-audit" -d direction=in "$CB/rules")
[[ "$code" == 403 && $(sqlv "select count(*) from rules where name = :'a';" "$NONCE-audit") == 0 ]] && ok "auditor cannot save a rule (403)" || bad "auditor save: $code"
[[ $(curl -sk -b "$CJ" -o /dev/null -w '%{http_code}' -d action=delete -d id=1 "$CB/rules") == 403 ]] && ok "change without CSRF token refused" || bad "no CSRF check"
r=$(smtp "$PORT_IN" "$NONCE-web@example.org" "$RCPT" "$NONCE-webrule"); [[ "$r" == "250 250" ]] && ok "message from the web rule's sender accepted" || bad "webrule send: $r"
st=""; for _ in $(seq 1 60); do st=$(sqlv "select r.status from recipients r join messages m using (gw_id) where m.env_from = :'a';" "$NONCE-web@example.org"); [[ "$st" == blocked ]] && break; sleep 1; done
[[ "$st" == blocked ]] && ok "the web rule blocked it" || bad "web rule result: '$st'"
[[ $(hits "$NONCE-rule") -eq 1 ]] && ok "rule hit recorded" || bad "rule hits: $(hits "$NONCE-rule")"
curl -sk -b "$CJ" -o /dev/null -d "csrf=$T" -d action=delete -d "id=$rid" "$CB/rules"
curl -sk -b "$CJ" -o /dev/null -d "csrf=$T" -d action=delete -d "id=$gid" "$CB/objects/who"
[[ $(sqlv "select count(*) from rules where name like :'nonce';") == 0 && $(sqlv "select count(*) from object_groups where name like :'nonce';") == 0 ]] \
  && ok "web rule and group deleted in the web" || bad "web rule/group left"
# the drag above gave every rule a new priority: the order as it was before the run (the owner's numbers)
if [[ -s "$RULES_BAK" ]] && ! diff -q <($MKMG rules export 2>/dev/null) "$RULES_BAK" >/dev/null; then
  $MKMG rules import "$RULES_BAK" --apply --actor claude-verify >/dev/null 2>&1 && ok "rule order restored after the drag" \
    || bad "rule order not restored: mkmg rules import $RULES_BAK --apply"
fi
grep -q 'could not be read' <<<"$(curl -sk -b "$CJ" "$CB/queues")" && bad "queue not readable by the console" || ok "Queues page reads the Postfix queue"
[[ $(curl -sk -b "$CJ" "$CB/admin?tab=syslog&unit=postfix&lines=50" | grep -c 'postfix/') -ge 1 ]] && ok "Syslog page reads the journal" || bad "journal not readable"
# ADR-0035: the link from the report of stage 4b signs in to that mailbox only; the letters are templates
CJL=$(mktemp); LC() { curl -sk -b "$CJL" -c "$CJL" -o /dev/null -w "$1" "${@:2}"; }
[[ $(LC '%{http_code}' "$CB$OPEN_LINK") == 200 && $(sqlv "select count(*) from web_sessions where user_name = lower(:'a');" "$RCPT") == 0 ]] \
  && ok "the page of the mailbox link signs nobody in by itself" || bad "mailbox link page"
[[ $(LC '%{redirect_url}' -X POST "$CB$OPEN_LINK") == "$CB/portal" ]] && ok "the mailbox link signs in without a password" || bad "mailbox link refused"
grep -q "$NONCE-spamlink" <<<"$(curl -sk -b "$CJL" "$CB/portal/q?state=released")" && ok "the owner sees the messages of the mailbox" || bad "mailbox link: message not shown"
# ADR-0036: a held message in the mailbox of its owner: shown in a frame of its own, delivered with the sender welcomelisted
$MKMG settings set spam.threshold_low 0 --actor claude-verify >/dev/null && $MKMG settings set spam.threshold_mid 0 --actor claude-verify >/dev/null
r=$(send_file "$IP" "$NONCE@example.invalid" "$RCPT" "$TESTDATA/attachments.eml" "$NONCE-mailbox"); [[ "$r" == "250 250" ]] || bad "mailbox: $r"
for _ in $(seq 1 60); do [[ $(q_items spam held) -ge 1 ]] && break; sleep 1; done
restore_thresholds
mid=$(sqlv "select q.id from quarantine_items q join messages m using (gw_id) where m.env_from like :'nonce' and q.kind = 'spam' and q.state = 'held' limit 1;")
QM="$CB/portal/q"
grep -q "data-row href=\"/portal/q/$mid\"" <<<"$(curl -sk -b "$CJL" "$QM")" && ok "the held message is in the list of its owner" || bad "mailbox: item '$mid' not listed"
h=$(curl -sk -b "$CJL" -D - "$QM/$mid/body")
grep -qi '^content-security-policy: sandbox;' <<<"$h" && grep -q '^HTTP/[0-9.]* 200' <<<"$h" && grep -q 'Nothing to see here' <<<"$h" && ok "its text is served sandboxed" || bad "mailbox frame: $(head -c 200 <<<"$h")"
grep -q "$NONCE-mailbox" <<<"$(curl -sk -b "$CJL" "$QM/$mid/body?view=source")" && ok "the source text is shown" || bad "mailbox: no source text"
# ADR-0037: its attachments, opened by a service of its own; users see them only when the setting says so
$MKMG settings set quarantine.preview_users off --actor claude-verify >/dev/null
h=$(curl -sk -b "$CJL" -D - "$QM/$mid/body?file=0"); grep -q '^HTTP/[0-9.]* 404' <<<"$h" && grep -q 'This file is not shown\|просмотра нет' <<<"$h" && ok "attachments: not shown to users while off" || bad "attachments shown while off"
$MKMG settings set quarantine.preview_users on --actor claude-verify >/dev/null
grep -q 'src="data:image/png;base64,' <<<"$(curl -sk -b "$CJL" "$QM/$mid/body?file=0")" && ok "attachments: a picture" || bad "attachments: no picture"
h=$(curl -sk -b "$CJL" -D - "$QM/$mid/body?file=1")
grep -q 'Page 1 of 2\|Страница 1 из 2' <<<"$h" && grep -q 'src="data:image/' <<<"$h" && grep -qi '^content-security-policy: sandbox;' <<<"$h" \
  && dark=$(/opt/mkmg/current/venv/bin/python -I -c 'import base64,io,re,sys
from PIL import Image
im = Image.open(io.BytesIO(base64.b64decode(re.search(r"base64,([^\"]+)", sys.stdin.read())[1]))).convert("L")
print(sum(im.histogram()[:100]))' <<<"$h") && ((dark > 2000)) \
  && ok "attachments: the first page of a PDF, its text is drawn ($dark dark points)" || bad "attachments: PDF: $(tail -c 300 <<<"$h")"
grep -q 'claude contract text' <<<"$(curl -sk -b "$CJL" "$QM/$mid/body?file=2")" && ok "attachments: the text of a Word file" || bad "attachments: no text of Word"
grep -q "/portal/q/$mid?file=2" <<<"$(curl -sk -b "$CJL" "$QM/$mid")" && ! grep -q "/portal/q/$mid?file=3" <<<"$(curl -sk -b "$CJL" "$QM/$mid")" \
  && ok "attachments: an archive has no preview" || bad "attachments: links in the message"
$MKMG settings set quarantine.preview_users "$ORIG_PREVIEW" --actor claude-verify >/dev/null
# a program under the very same limits: what a broken-in reader of files could reach
props=(); while read -r l; do props+=(-p "$l"); done < <(sed -n '/^\[Service\]/,$p' /etc/systemd/system/mkmg-preview@.service \
  | grep -E '^[A-Z][A-Za-z]+=' | grep -vE '^(Type|ExecStart|Standard|Syslog|RuntimeMax|TimeoutStop)' \
  | sed 's/^RestrictAddressFamilies=none$/RestrictAddressFamilies=/')  # for systemd-run "none" is the empty value
out=$(systemd-run --quiet --pipe --wait "${props[@]}" /opt/mkmg/current/venv/bin/python -I - 2>&1 <<'PY'
import os, socket
def can(what, f):
    try:
        f(); print("REACHED", what)
    except (OSError, ValueError) as e:
        pass
can("key", lambda: open("/etc/mkmg/mail.key", "rb").read())
can("env", lambda: open("/etc/mkmg/mkmg.env").read())
can("mail", lambda: os.listdir("/var/lib/mkmg"))
can("queue", lambda: os.listdir("/var/spool/postfix"))
can("log", lambda: open("/var/log/messages"))
can("network", lambda: socket.create_connection(("127.0.0.1", 25), 3))
can("sockets", lambda: socket.socket(socket.AF_UNIX))
can("disk", lambda: open("/tmp/x", "wb", 0).write(b"x"))
if os.getpid() != 1: print("REACHED other processes: pid", os.getpid())
print("probe done, uid", "root" if os.getuid() == 0 else "own")
PY
)
[[ "$out" == "probe done, uid own" ]] && ok "attachments: the reader reaches no key, mail, network, disk" || bad "attachments: isolation: $(head -c 400 <<<"$out")"
[[ "$(stat -c '%a %U:%G' /run/mkmg-preview.sock 2>/dev/null)" == "660 root:mkmg" ]] && systemctl is-active --quiet mkmg-preview.socket \
  && ok "attachments: socket 660 root:mkmg" || bad "attachments: $(stat -c '%a %U:%G' /run/mkmg-preview.sock 2>&1)"
curl -sk -b "$CJL" -o /dev/null "$QM/$mid"
[[ $(sqlv "select seen_at is not null from quarantine_items where id = :'a';" "$mid") == t ]] && ok "opened: marked as read" || bad "mailbox: not marked as read"
[[ $(sqlv "select owner_seen_at is not null from quarantine_items where id = :'a';" "$mid") == t ]] \
  && ok "opened by the owner: no report names it again" || bad "mailbox: not marked as read by the owner"
TL=$(csrf_of "$CJL" "/portal/q/$mid"); two=$(mktemp)
for _ in 1 2; do curl -sk -b "$CJL" -o /dev/null -w '%{http_code}\n' -d "csrf=$TL" -d action=release_welcome "$QM/$mid" >>"$two" & done; wait
code=$(sort "$two" | xargs); rm -f "$two"  # two clicks at once: one delivers, the other is told so
[[ "$code" == "303 409" && $(sqlv "select count(*) from actions_log where action = 'release' and detail like 'spam; item ' || :'a' || '%';" "$mid") == 1 ]] \
  && ok "two clicks at once deliver once" || bad "two clicks at once: $code"
f=$(sink_file "$NONCE-mailbox") && grep -q '^X-MKMG-Released:' "$f" && ok "delivered from the mailbox" || bad "mailbox delivery: no copy in the sink"
[[ $(sqlv "select kind from user_lists where pattern = :'a';" "$NONCE@example.invalid") == welcome ]] && ok "the sender is on the welcomelist" || bad "mailbox: sender not listed"
sqlv "delete from user_lists where pattern = :'a';" "$NONCE@example.invalid" >/dev/null
[[ $(LC '%{redirect_url}' "$CB/dashboard") == *"/login"* ]] && ok "the mailbox link does not open the console" || bad "mailbox link opened the console"
[[ $(LC '%{http_code}' -X POST "$CB${OPEN_LINK%??}xx") == 404 ]] && ok "a changed link is refused" || bad "changed link accepted"
[[ $(curl -sk -b "$CJ" -o /dev/null -w '%{http_code}' -d "csrf=$T" -d letter=report -d lang=ru --data-urlencode "subject=$NONCE letter {{ count }}" \
  --data-urlencode "html=<p>claude {{ address }}</p>" --data-urlencode "to=$NONCE-letter@example.org" "$CB/config/spam/letters/test") == 200 ]] \
  && ok "test letter from the web" || bad "test letter refused"
f=$(for _ in $(seq 1 60); do x=$(grep -rl "^Subject: $NONCE letter 2" "$SINK" 2>/dev/null | head -1); [[ -n "$x" ]] && echo "$x" && break; sleep 1; done)
[[ -n "$f" ]] && grep -q 'claude user@example.org' "$f" && ok "the test letter is in the sink, filled in" || bad "no test letter in the sink"
[[ $(curl -sk -b "$CJ" -o /dev/null -w '%{http_code}' -d "csrf=$T" -d letter=report -d lang=ru -d subject=x --data-urlencode "html={{ nothing }}" "$CB/config/spam/letters") == 400 ]] \
  && ok "a wrong template is not saved" || bad "wrong template saved"
curl -sk -b "$CJ" -o /dev/null -d "csrf=$T" "$CB/config/spam/revoke-links"
[[ $(LC '%{redirect_url}' "$CB/portal") == "$CB/portal/login" && $(LC '%{http_code}' "$CB$OPEN_LINK") == 404 \
  && $(curl -s -o /dev/null -w '%{http_code}' "http://127.0.0.1:$PORT/quarantine/$token") == 404 ]] \
  && ok "revoked: the sign-in and both kinds of links ended" || bad "a revoked link still works"
rm -f "$CJL"
before=$(ls /var/lib/mkmg/requests-done 2>/dev/null | wc -l)
curl -sk -b "$CJ" -o /dev/null -d "csrf=$T" -d action=apply "$CB/admin"
res=""; for _ in $(seq 1 120); do
  res=$(grep -l '"actor": "web:claude-verify-admin"' /var/lib/mkmg/requests-done/*.json 2>/dev/null | tail -1); [[ -n "$res" ]] && break; sleep 1
done
[[ -n "$res" ]] && grep -q '"rc": 0' "$res" && ok "root task (apply configuration) done, rc 0" || bad "root task: ${res:-none} $(cat "$res" 2>/dev/null | head -c 300)"
# ADR-0029: a change of the network from the web is in force, waits for "Keep", and goes back on "Return now"
net_now() { nmcli -t -g ipv4.method,ipv4.addresses,ipv4.gateway,ipv4.dns,ipv4.dns-search,ipv6.method,ipv6.dns-search connection show uuid "$NET_UUID"; }
net_wait() {  # the web answers that nothing is being done; prints the id of the waiting change
  local s; for _ in $(seq 1 60); do
    s=$(curl -sk -b "$CJ" "$CB/config/network/state"); grep -q '"wait":false' <<<"$s" && { sed -n 's/.*"pending":"\([^"]*\)".*/\1/p' <<<"$s"; return 0; }; sleep 1
  done; return 1
}
net_post() { curl -sk -b "$CJ" -o /dev/null -w '%{http_code}' -d "csrf=$T" "$@" "$CB/config/network"; }
NET=$($MKMG net show 2>/dev/null)
NET_UUID=$(python3 -I -c 'import json,sys; print(json.load(sys.stdin)["network"]["dns"]["uuid"])' <<<"$NET")
mapfile -t NET_DNS < <(python3 -I -c 'import json,sys; print(*json.load(sys.stdin)["network"]["dns"]["servers"], sep="\n")' <<<"$NET")
systemctl is-enabled --quiet mkmg-net-recover.service && ok "return of the network at boot is enabled" || bad "mkmg-net-recover.service not enabled"
if [[ -n "$NET_UUID" && ! -e /etc/mkmg/net/pending.json ]]; then
  NET_WAS=$(net_now); RESOLV_WAS=$(cat /etc/resolv.conf)
  c1=$(net_post -d action=dns -d search=claude-verify.example.local -d "dns1=${NET_DNS[0]:-}" -d "dns2=${NET_DNS[1]:-}" -d "dns3=${NET_DNS[2]:-}")
  [[ "$c1" == 303 && "$(net_now)" == "$NET_WAS" ]] && ok "network: OK in the window changes nothing yet" || bad "network draft: $c1"
  net_post -d action=apply >/dev/null; net_id=$(net_wait)
  [[ -n "$net_id" ]] && grep -q claude-verify.example.local <<<"$(net_now)" && grep -q claude-verify.example.local /etc/resolv.conf \
    && systemctl is-active --quiet mkmg-net-settle.timer && ok "network: applied, waits for Keep, the return timer runs" || bad "network apply: id '$net_id', $(net_now | tr '\n' ' ')"
  net_post -d action=revert >/dev/null; net_id=$(net_wait)
  [[ -z "$net_id" && "$(net_now)" == "$NET_WAS" && "$(cat /etc/resolv.conf)" == "$RESOLV_WAS" && ! -e /etc/mkmg/net/pending.json ]] \
    && ! systemctl is-active --quiet mkmg-net-settle.timer && ok "network: Return now gives the same profile and resolv.conf" || bad "network return: $(net_now | tr '\n' ' ')"
else
  bad "network: not read, or a change already waits"
fi
# ADR-0030: the window of the server console is /bin/login and nothing else
[[ "$(stat -c '%a %U:%G' /run/mkmg-terminal.sock 2>/dev/null)" == "660 root:mkmg" ]] && systemctl is-active --quiet mkmg-terminal.socket \
  && ok "server console: socket 660 root:mkmg" || bad "server console: $(stat -c '%a %U:%G' /run/mkmg-terminal.sock 2>&1)"
$MKMG settings set terminal.enabled off --actor claude-verify >/dev/null
[[ $(curl -sk -b "$CJ" -o /dev/null -w '%{http_code}' "$CB/admin/terminal") == 403 ]] && ok "server console: off means off" || bad "server console opens while off"
$MKMG settings set terminal.enabled on --actor claude-verify >/dev/null
[[ $(curl -sk -b "$CJA" -o /dev/null -w '%{http_code}' "$CB/admin/terminal") == 403 ]] && ok "server console: not for the auditor" || bad "auditor opens the server console"
useradd -m -s /bin/bash claude-verify-term && TPW=$(head -c 18 /dev/urandom | base64 | tr -d '/+=') && chpasswd <<<"claude-verify-term:$TPW"
out=$(TPW="$TPW" CB="$CB" T="$T" /opt/mkmg/current/venv/bin/python -I - "$CJ" 2>&1 <<'PY'
import asyncio, json, os, ssl, sys, urllib.parse, urllib.request
import websockets
cb, csrf = os.environ["CB"], os.environ["T"]
cookie = next(f"{f[5]}={f[6]}" for f in (x.rstrip("\n").split("\t") for x in open(sys.argv[1])) if len(f) == 7 and f[5] == "mkmg_session")
ctx = ssl.create_default_context(); ctx.check_hostname = False; ctx.verify_mode = ssl.CERT_NONE
def ticket():
    r = urllib.request.Request(cb + "/admin/terminal/ticket", urllib.parse.urlencode({"csrf": csrf}).encode(), {"Cookie": cookie})
    return json.load(urllib.request.urlopen(r, context=ctx, timeout=10))["ticket"]
def connect(origin):
    return websockets.connect(cb.replace("https", "wss") + "/admin/terminal/ws", ssl=ctx, origin=origin, additional_headers={"Cookie": cookie})
async def until(ws, text, got=""):
    while text not in got:
        got += (await asyncio.wait_for(ws.recv(), 20)).decode("utf-8", "replace")
    return got
async def main():
    try:
        async with connect("https://evil.example"):
            sys.exit("a foreign page was let in")
    except websockets.InvalidStatus:
        pass
    async with connect(cb) as ws:
        await ws.send(json.dumps({"ticket": ticket(), "rows": 33, "cols": 111}))
        await until(ws, "ogin: ")
        await ws.send(json.dumps({"d": "claude-verify-term\r"}))
        await until(ws, "assword: ")
        await ws.send(json.dumps({"d": os.environ["TPW"] + "\r"}))
        await until(ws, "claude-verify-term@")  # the prompt; its end may be coloured
        await ws.send(json.dumps({"d": "echo id=$(id -un) size=$(stty size) end; sleep 987 & exit\r"}))
        print(await until(ws, "size=33 111 end"))
        try:
            while True:
                await asyncio.wait_for(ws.recv(), 20)
        except websockets.ConnectionClosed as e:
            print("closed:", e.rcvd.reason)
asyncio.run(main())
PY
)
grep -q 'id=claude-verify-term size=33 111 end' <<<"$out" && grep -q 'closed: ended' <<<"$out" \
  && ok "server console: sign-in by /bin/login, window size, the end of the session closes the window" || bad "server console: $(tail -c 400 <<<"$out")"
for _ in $(seq 1 15); do [[ -z "$(systemctl list-units 'mkmg-terminal@*' --no-legend --plain)" ]] && break; sleep 1; done
[[ -z "$(systemctl list-units 'mkmg-terminal@*' --no-legend --plain)" ]] && ok "server console: nothing is left running" || bad "server console left: $(systemctl list-units 'mkmg-terminal@*' --no-legend --plain)"
[[ $(sqlv "select count(*) from audit where action in ('terminal.open','terminal.close') and actor = 'web:claude-verify-admin' and at > to_timestamp($START_EPOCH);") -eq 2 \
  && $(sqlv "select count(*) from audit where at > to_timestamp($START_EPOCH) and position(:'a' in coalesce(new_value,'')) > 0;" "$TPW") -eq 0 ]] \
  && ok "server console: opening and closing in the audit, typed text is not" || bad "server console: audit"
# a link planted by the service user in the request queue is never followed by root
KEYSUM=$(sha256sum /etc/mkmg/mail.key | cut -d' ' -f1)
LRID="$(date -u +%Y%m%d%H%M%S)-c1a0de00"
runuser -u mkmg -- ln -s /etc/mkmg/mail.key "/var/lib/mkmg/requests/$LRID.json"
for _ in $(seq 1 60); do [[ -e "/var/lib/mkmg/requests-done/$LRID.json" ]] && break; sleep 1; done
grep -q '"state": "rejected"' "/var/lib/mkmg/requests-done/$LRID.json" 2>/dev/null && [[ ! -e "/var/lib/mkmg/requests/$LRID.json" ]] \
  && [[ "$(sha256sum /etc/mkmg/mail.key | cut -d' ' -f1)" == "$KEYSUM" ]] && ok "root task: planted link rejected, key untouched" \
  || bad "root task: planted link not rejected ($(cat "/var/lib/mkmg/requests-done/$LRID.json" 2>/dev/null | head -c 200))"
rm -f "/var/lib/mkmg/requests/$LRID.json" "/var/lib/mkmg/requests-done/$LRID.json"
# a FIFO planted in the queue does not hold the root task
FRID="$(date -u +%Y%m%d%H%M%S)-f1f0f1f0"
runuser -u mkmg -- mkfifo "/var/lib/mkmg/requests/$FRID.json"
for _ in $(seq 1 60); do [[ -e "/var/lib/mkmg/requests-done/$FRID.json" ]] && break; sleep 1; done
grep -q '"state": "rejected"' "/var/lib/mkmg/requests-done/$FRID.json" 2>/dev/null && ok "root task: planted FIFO rejected without waiting" \
  || bad "root task: FIFO not rejected"
rm -f "/var/lib/mkmg/requests/$FRID.json" "/var/lib/mkmg/requests-done/$FRID.json"
rm -f "$CJ" "$CJA"

echo "== count: sink 18 (1b: 4, the control message of the smuggling check, .exe, 3 archives, 3 released spam, report, test letter, DKIM, DNSBL verdict, 2 after recovery); blocked 1 (+1 web rule); held 5; queue 0"
n=$(grep -rl -- "$NONCE" "$SINK" | wc -l); [[ "$n" -eq 18 ]] && ok "sink has 18 of 18" || bad "sink has $n of 18"
[[ $(hits "Spam high") -eq 1 ]] && ok "blocked 1" || bad "blocked $(hits "Spam high")"
held=$(( $(q_items virus held) + $(q_items attachment held) )); [[ "$held" -eq 5 ]] && ok "quarantine held 5" || bad "quarantine held $held"
q=$(in_queue "$NONCE"); [[ "$q" -eq 0 ]] && ok "queue: 0 test messages" || bad "queue: $q test messages"

echo "== stage 6: outbound — DKIM, disclaimer, notify, routes, rate limit (all to the sink)"
S6="$NONCE-s6"
$MKMG rules export > "$RULES_BAK" && ok "rules saved before stage 6 changes" || bad "rules export"
$MKMG dkim keygen --selector claude-verify >/dev/null && [[ -s /etc/mkmg/dkim/claude-verify.key ]] \
  && ok "DKIM key generated (root:mkmg 640: $(stat -c '%U:%G %a' /etc/mkmg/dkim/claude-verify.key))" || bad "dkim keygen"
$MKMG settings set dkim.selector claude-verify --actor claude-verify >/dev/null
$MKMG settings set dkim.sign on --actor claude-verify >/dev/null
r=$(smtp "$PORT_OUT" "$S6-dkim@$OURDOM" "claude-ext@example.org" "$S6-dkim"); [[ "$r" == "250 250" ]] && ok "outbound accepted ($r)" || bad "outbound: $r"
if f=$(sink_file "$S6-dkim"); then
  REC=$($MKMG dkim show --selector claude-verify | sed 's/^[^ ]* TXT //')
  v=$(/opt/mkmg/current/venv/bin/python -I - "$f" "$REC" <<'PY'
import sys, dkim
m = open(sys.argv[1], "rb").read().replace(b"\r\n", b"\n").replace(b"\n", b"\r\n")
print(dkim.verify(m, dnsfunc=lambda name, timeout=5: sys.argv[2].encode()))
PY
)
  [[ "$v" == "True" ]] && ok "DKIM signature verifies (d=$OURDOM s=claude-verify)" || bad "DKIM verify: $v"
else bad "signed message not in the sink"; fi
r=$(smtp "$PORT_IN" "$S6-in@example.org" "$RCPT" "$S6-in-nosig"); f=$(sink_file "$S6-in-nosig") && ! grep -q 's=claude-verify' "$f" \
  && ok "inbound not signed while signing is on" || bad "inbound signed or lost ($r)"
$MKMG settings set dkim.sign off --actor claude-verify >/dev/null

# disclaimer for our senders to outside, notify the sender, through a rule set changed for the test
/opt/mkmg/current/venv/bin/python -I - "$RULES_BAK" "$OURDOM" "$S6" > "$RULES_BAK.s6" <<'PY'
import sys, yaml
data = yaml.safe_load(open(sys.argv[1]))
dom, tag = sys.argv[2], sys.argv[3]
for g in data["groups"]:
    if g["name"] == "disclaimer-senders":
        g["items"] = [{"type": "email", "value": f"{tag}-disc@{dom}"}]
data["groups"].append({"name": f"{tag}-g", "kind": "who", "description": "claude-verify",
                       "items": [{"type": "email", "value": f"{tag}-notify@{dom}"}]})
disc = set()
for g in data["groups"]:  # ADR-0019: the disclaimer is an action object, the rule names it
    if g["kind"] == "action" and g["items"][0]["type"] == "disclaimer":
        g["items"][0]["value"]["text"] = f"{tag} disclaimer text"
        disc.add(g["name"])
for r in data["rules"]:
    if r["name"] == "Disclaimer":
        r["enabled"] = True
        assert disc & set(r["actions"]), r["actions"]
data["rules"].append({"name": f"{tag}-notify", "direction": "out", "priority": 50, "enabled": True,
                      "from": [f"{tag}-g"], "actions": [{"type": "notify", "to": "__SENDER__"}]})
print(yaml.safe_dump(data, allow_unicode=True, sort_keys=False))
PY
$MKMG rules import "$RULES_BAK.s6" --apply --actor claude-verify >/dev/null && ok "test rules applied" || bad "test rules import"
python3 -I - "$S6-disc@$OURDOM" "claude-ext@example.org" "$RCPT" "$S6-disc" <<'PY'
import smtplib, sys
sender, ext, internal, subj = sys.argv[1:5]
s = smtplib.SMTP("127.0.0.1", int(__import__("os").environ["PORT_OUT"]), timeout=60); s.ehlo("verify.example.org")
s.sendmail(sender, [ext, internal], f"From: <{sender}>\r\nTo: <{ext}>\r\nSubject: {subj}\r\n\r\nbody\r\n".encode()); s.quit()
PY
sleep 3
for _ in $(seq 1 60); do [[ $(grep -rl -- "Subject: $S6-disc" "$SINK" 2>/dev/null | wc -l) -ge 2 ]] && break; sleep 1; done
n_disc=$(grep -rl -- "$S6 disclaimer text" "$SINK" 2>/dev/null | wc -l); n_all=$(grep -rl -- "Subject: $S6-disc" "$SINK" 2>/dev/null | wc -l)
[[ "$n_all" -eq 2 && "$n_disc" -eq 1 ]] && ok "disclaimer: 1 of 2 copies (external only)" || bad "disclaimer copies: $n_disc of $n_all"
r=$(smtp "$PORT_IN" "$S6-disc@example.org" "$RCPT" "$S6-in-disc"); f=$(sink_file "$S6-in-disc") && ! grep -q "disclaimer text" "$f" \
  && ok "inbound: no disclaimer" || bad "inbound disclaimer ($r)"
r=$(smtp "$PORT_OUT" "$S6-notify@$OURDOM" "claude-ext@example.org" "$S6-ntf"); sleep 3
n=$(grep -rl -- "$S6-ntf" "$SINK" 2>/dev/null | wc -l); notice=$(grep -rl -- "$S6-ntf" "$SINK" 2>/dev/null | xargs -r grep -l "Auto-Submitted: auto-generated" | wc -l)
[[ "$n" -eq 2 && "$notice" -eq 1 ]] && ok "notify: message + 1 notice to the sender" || bad "notify: $n files, $notice notices"
$MKMG rules import "$RULES_BAK" --apply --actor claude-verify >/dev/null && ok "rules restored" || bad "rules restore"

# route for our domain (to the sink as well) and the outbound rate limit per sender domain
$MKMG settings set mail.transports "$OURDOM=[127.0.0.1]:2526" --actor claude-verify >/dev/null && $MKMG postfix apply >/dev/null
[[ "$(postmap -q "$OURDOM" texthash:/etc/postfix/mkmg_transport)" == "relay:[127.0.0.1]:2526" ]] && ok "route rendered (transport_maps)" || bad "route not rendered"
r=$(smtp "$PORT_IN" "$S6-route@example.org" "$RCPT" "$S6-route"); sink_file "$S6-route" >/dev/null && ok "delivered by the route" || bad "route delivery ($r)"
$MKMG settings set mail.transports "" --actor claude-verify >/dev/null && $MKMG postfix apply >/dev/null
$MKMG settings set out.rate_limit_per_domain 2 --actor claude-verify >/dev/null; sleep 6
codes=""; for i in 1 2 3; do codes+="$(smtp "$PORT_OUT" "$S6-rate@$OURDOM" "claude-ext@example.org" "$S6-rate-$i" | cut -d' ' -f1) "; done
[[ "$codes" == "250 250 450 " ]] && ok "rate limit: 250 250 450 (third refused, retried later)" || bad "rate limit codes: $codes"
$MKMG settings set out.rate_limit_per_domain 0 --actor claude-verify >/dev/null
#== ADR-0044 – 0047: TLS per domain, senders without checks, limit for a sender, second factor
access_section
#== ADR-0048: direct delivery to the servers of the recipients
direct_section
#== rule actions: delivery host, subject tag, tag, drop; ADR-0025

# rule actions (20.12.2026): deliver via a delivery host (FILTER in the re-inject header checks), subject tag,
# tag in the Tracking Center, drop without a report
RA="$NONCE-ra"
$MKMG settings set mail.delivery_hosts "claude-verify=[127.0.0.1]:2526" --actor claude-verify >/dev/null && $MKMG postfix apply >/dev/null
grep -qxF '/^X-MKMG-Route: claude-verify$/ FILTER relay:[127.0.0.1]:2526' /etc/postfix/mkmg_header_checks \
  && tail -1 /etc/postfix/mkmg_header_checks | grep -qxF '/^X-MKMG-Route:/ HOLD' \
  && ok "delivery host rendered (FILTER) with HOLD for unknown names" || bad "delivery host not rendered"
/opt/mkmg/current/venv/bin/python -I - "$RULES_BAK" "$RA" > "$RULES_BAK.ra" <<'PY'
import sys, yaml
data = yaml.safe_load(open(sys.argv[1]))
tag = sys.argv[2]
for who in ("route", "drop"):
    data["groups"].append({"name": f"{tag}-{who}", "kind": "who", "description": "claude-verify",
                           "items": [{"type": "email", "value": f"{tag}-{who}@example.org"}]})
data["rules"].append({"name": f"{tag}-route", "direction": "in", "priority": 99, "enabled": True,
                      "from": [f"{tag}-route"], "actions": [
                          {"type": "route", "host": "claude-verify"},
                          {"type": "subject_tag", "tag": "[claude-tag]"},
                          {"type": "tag", "tag": "claude-verify"}]})
data["rules"].append({"name": f"{tag}-drop", "direction": "in", "priority": 99, "enabled": True,
                      "from": [f"{tag}-drop"], "actions": [{"type": "drop"}]})
print(yaml.safe_dump(data, allow_unicode=True, sort_keys=False))
PY
$MKMG rules import "$RULES_BAK.ra" --apply --actor claude-verify >/dev/null && ok "rule actions: test rules applied" || bad "rule actions: rules import"
since=$(date '+%Y-%m-%d %H:%M:%S')
r=$(smtp "$PORT_IN" "$RA-route@example.org" "$RCPT" "$RA-route")
if f=$(sink_file "$RA-route"); then
  grep -q '^Subject: \[claude-tag\] ' "$f" && grep -q '^X-MKMG-Route: claude-verify' "$f" \
    && ok "deliver via + subject tag: in the sink with [claude-tag]" || bad "deliver via: subject or route header missing"
  for _ in $(seq 1 30); do journalctl --since "$since" -q 2>/dev/null | grep -c 'filter: header X-MKMG-Route: claude-verify' >/dev/null && break; sleep 1; done
  journalctl --since "$since" -q 2>/dev/null | grep -c 'filter: header X-MKMG-Route: claude-verify' >/dev/null \
    && ok "deliver via: Postfix applied the FILTER (cleanup log)" || bad "deliver via: no FILTER line in the log"
  g=$(gw_of "$f")
  n=$(runuser -u mkmg -- psql -qtA -d mkmg -v g="$g" <<<"select count(*) from rule_hits where gw_id = :'g' and action = 'tag:claude-verify';")
  [[ "$n" == "1" ]] && ok "tag kept for the Tracking Center ($g)" || bad "tag rows: $n"
  # ADR-0025: the subject as received (no tag of the rule)
  n=$(runuser -u mkmg -- psql -qtA -d mkmg -v g="$g" <<<"select subject from messages where gw_id = :'g';")
  [[ "$n" == "$RA-route" ]] && ok "subject kept as received" || bad "subject in the database: '$n'"
  r=$(send_file 127.0.0.1 "$NONCE-nul@example.org" "$RCPT" EICAR-NUL "$NONCE-nul")
  n=0; for _ in $(seq 1 30); do n=$(sqlv "select count(*) from quarantine_items q join messages m using (gw_id) where m.env_from = :'a' and q.state = 'held' and q.subject = :'b' and m.subject = q.subject;" "$NONCE-nul@example.org" "$NONCE-nul Сч ёт"); [[ "$n" == 1 ]] && break; sleep 1; done
  [[ "$n" == 1 ]] && ok "a zero byte in the subject: quarantined, the subject is readable" || bad "zero byte in the subject: items $n, SMTP: $r"
  n=$(runuser -u mkmg -- psql -qtA -d mkmg <<<"select lower('СЧЁТ') = 'счёт';")
  [[ "$n" == t ]] && ok "the search by subject ignores case in Russian" || bad "lower() of the database leaves Cyrillic as it is"
else bad "deliver via: message not in the sink ($r)"; fi
r=$(smtp "$PORT_IN" "$RA-drop@example.org" "$RCPT" "$RA-drop"); sleep 8
st=$(runuser -u mkmg -- psql -qtA -d mkmg -v s="$RA-drop@example.org" <<<"select string_agg(r.status, ',') from recipients r join messages m using (gw_id) where m.env_from = :'s';")
# the subject is in a non-delivery report too: nothing in the sink = neither the message nor a report
! grep -rqF -- "$RA-drop" "$SINK" 2>/dev/null && [[ "$st" == "blocked" ]] \
  && ok "drop: not delivered, recorded as blocked, no report ($r)" || bad "drop: status '$st' ($r)"
$MKMG rules import "$RULES_BAK" --apply --actor claude-verify >/dev/null && ok "rules restored after rule actions" || bad "rules restore"

echo "== ADR-0041: points of the rules with SpamAssassin switched off; a personal list is stronger"
PT="$NONCE-pt"
pt_status() {  # waits for the outcome of the message of this sender
  local st=""
  for _ in $(seq 1 60); do
    st=$(sqlv "select r.status from recipients r join messages m using (gw_id) where m.env_from = :'a';" "$1")
    case "$st" in delivered|quarantined|blocked) break ;; esac; sleep 1
  done
  echo "$st"
}
$MKMG settings set checks.spam off --actor claude-verify >/dev/null
/opt/mkmg/current/venv/bin/python -I - "$RULES_BAK" "$PT" > "$RULES_BAK.ra" <<'PY'
import sys, yaml
data, tag = yaml.safe_load(open(sys.argv[1])), sys.argv[2]
for name, points, who in (("p6", 6, ("hold", "hold2", "sum", "welcome")), ("m4", -4, ("sum",)), ("p10", 10, ("block", "welcome"))):
    data["groups"].append({"name": f"{tag}-{name}-from", "kind": "who", "description": "claude-verify",
                           "items": [{"type": "email", "value": f"{tag}-{w}@example.org"} for w in who]})
    data["rules"].append({"name": f"{tag}-{name}", "direction": "in", "priority": 99, "enabled": True,
                          "from": [f"{tag}-{name}-from"], "actions": [{"type": "add_points", "points": points}]})
print(yaml.safe_dump(data, allow_unicode=True, sort_keys=False))
PY
$MKMG rules import "$RULES_BAK.ra" --apply --actor claude-verify >/dev/null && ok "points: test rules applied" || bad "points: rules import"
sqlv "insert into user_lists (owner, kind, pattern, created_by, created_at) values (lower(:'b'), 'welcome', :'a', 'claude-verify', now());" "$PT-welcome@example.org" "$RCPT" >/dev/null
for w in hold hold2 sum block welcome; do smtp "$PORT_IN" "$PT-$w@example.org" "$RCPT" "$PT-$w" >/dev/null; done
for pair in hold:quarantined hold2:quarantined sum:delivered block:blocked welcome:delivered; do
  w=${pair%%:*}; st=$(pt_status "$PT-$w@example.org")
  [[ "$st" == "${pair##*:}" ]] && ok "points, $w: $st" || bad "points, $w: '$st', expected ${pair##*:}"
done
n=$(sqlv "select count(*) from verdicts v join messages m using (gw_id) where m.env_from = :'a' and v.source = 'spam' and v.score is not null;" "$PT-hold@example.org")
[[ "$n" == 0 ]] && ok "points: no SpamAssassin score behind the decision" || bad "points: SpamAssassin scored the message"
f=$(sink_file "$PT-sum") && grep -q '^X-MKMG-Rule-Score: +2.0' "$f" && ok "points: +6 and -4 in the header as +2.0" || bad "points: no X-MKMG-Rule-Score: +2.0"
f=$(sink_file "$PT-welcome") && ! grep -q '^X-MKMG-Rule-Score' "$f" && ok "points: not counted for a sender on the personal welcomelist" || bad "points: welcomelisted message"
sqlv "delete from user_lists where pattern = :'a';" "$PT-welcome@example.org" >/dev/null
$MKMG settings set checks.spam "$ORIG_SPAM_CHECK" --actor claude-verify >/dev/null
$MKMG rules import "$RULES_BAK" --apply --actor claude-verify >/dev/null && ok "rules restored after points" || bad "rules restore after points"

echo "== ADR-0042: the quarantine for other systems; viruses only for an administrator"
#needs: ADR-0041
AJ="$RULES_BAK.aj"; c_login "$AJ" claude-verify-admin "$CPW" >/dev/null; AU="$CB/api/v1/quarantine"
api_key() {  # name scope rights... → the key, as the page shows it once
  local name=$1 scope=$2 args=(); shift 2; for x in "$@"; do args+=(--data-urlencode "rights[]=$x"); done
  curl -sk -b "$AJ" --data-urlencode "csrf=$(csrf_of "$AJ" /config/api)" -d action=add --data-urlencode "name=$name" -d "scope=$scope" \
    -d days=30 --data-urlencode "networks=127.0.0.0/8" "${args[@]}" "$CB/config/api" | sed -n 's/.*value="\(mkmg_[^"]*\)".*/\1/p' | head -1
}
api() {  # METHOD KEY PATH → "<code> <body>"
  curl -sk -X "$1" -H "Authorization: Bearer $2" -w '\n%{http_code}' "$AU$3" | python3 -c 'import sys; b, _, c = sys.stdin.read().rpartition("\n"); print(c, b)'
}
KU=$(api_key claude-verify-user user view release); KA=$(api_key claude-verify-all all view delete)
[[ ${#KU} -gt 45 && ${#KA} -gt 45 ]] && ok "two keys made in the console" || bad "API keys not made"
[[ $(sqlv "select count(*) from api_keys where key_hash = encode(sha256(convert_to(:'a', 'UTF8')), 'hex');" "$KU") == 1 ]] && ok "only the hash of the key is in the database" || bad "API key hash"
aid() { sqlv "select q.id from quarantine_items q join messages m using (gw_id) where m.env_from = :'a';" "$1"; }
H1=$(aid "$PT-hold@example.org"); H2=$(aid "$PT-hold2@example.org")
[[ $(api GET mkmg_wrong "") == 401* && $(api GET "$KU" "") == 400*user_required* ]] && ok "no key: 401, no mailbox named: 400" || bad "API: wrong key or no mailbox"
r=$(api GET "$KU" "?user=$RCPT&limit=200"); [[ "$r" == 200* && "$r" == *"$PT-hold@example.org"* ]] && ok "the list has the held message" || bad "API list: ${r:0:200}"
r=$(api GET "$KU" "/$H1?user=claude-nobody@$DOMAIN"); [[ "$r" == 404* ]] && ok "a message of another mailbox: 404" || bad "API, another mailbox: ${r:0:200}"
r=$(api GET "$KU" "/$H1?user=$RCPT"); [[ "$r" == 200* && "$r" == *'"text":"'* ]] && ok "the text of a message" || bad "API message: ${r:0:200}"
r=$(api POST "$KU" "/$H1/delete?user=$RCPT"); [[ "$r" == 403*not_allowed* ]] && ok "a key without the right to delete: 403" || bad "API delete without the right: ${r:0:200}"
r=$(api POST "$KU" "/$H1/release?user=$RCPT"); r2=$(api POST "$KU" "/$H1/release?user=$RCPT")
sink_file "$PT-hold@example.org" >/dev/null; sleep 3; n=$({ grep -rlF -- "$PT-hold@example.org" "$SINK" || true; } | wc -l)
[[ "$r" == 200*released* && "$r2" == 409* && "$n" == 1 ]] && ok "delivered, the second request: 409, one copy in the sink" || bad "API deliver: ${r:0:200} / ${r2:0:200}, copies $n"
r=$(api POST "$KA" "/$H2/delete"); [[ "$r" == 200*deleted* && $(sqlv "select state from quarantine_items where id = :'a'::int;" "$H2") == deleted ]] && ok "deleted by the key for all messages" || bad "API delete: ${r:0:200}"
AV=$(sqlv "select id from quarantine_items where kind = 'virus' and state = 'held' order by id desc limit 1;")
[[ -n "$AV" && $(api GET "$KA" "/$AV") == 404* && $(api POST "$KA" "/$AV/delete") == 404* ]] && ok "a virus does not exist for the API" || bad "API and a virus: item '$AV'"
[[ $(sqlv "select count(*) from actions_log a join messages m using (gw_id) where m.env_from = :'a' and a.actor = 'api:claude-verify-user' and a.action = 'release';" "$PT-hold@example.org") == 1 ]] && ok "the name of the key is in the log" || bad "API: no line in the log"
AK=$(sqlv "select id from api_keys where name = 'claude-verify-user';")
curl -sk -b "$AJ" -o /dev/null --data-urlencode "csrf=$(csrf_of "$AJ" /config/api)" -d action=revoke -d "id=$AK" "$CB/config/api"
[[ $(api GET "$KU" "?user=$RCPT") == 401* ]] && ok "a revoked key: 401 at once" || bad "API: the revoked key works"
AK=$(sqlv "select id from api_keys where name = 'claude-verify-all';")
curl -sk -b "$AJ" -o /dev/null --data-urlencode "csrf=$(csrf_of "$AJ" /config/api)" -d action=revoke -d "id=$AK" "$CB/config/api"
[[ $(curl -sk -b "$AJ" -o /dev/null -w '%{http_code}' "$CB/quarantines/virus") == 200 ]] && ok "the administrator opens the virus quarantine" || bad "virus quarantine for the administrator"
page=$(curl -sk -b "$AJ" -w '%{http_code}' "$CB/audit"); [[ "$page" == *200 && "$page" == *'Request to the API with a wrong key'* ]] && ok "the wrong key is in the audit log, the page opens" || bad "audit log after a wrong key"
AJ2="$RULES_BAK.aj2"; c_login "$AJ2" claude-verify-audit "$CPW" >/dev/null; r=""
for x in /quarantines/mail /quarantines/virus "/quarantines/virus/$AV/body" /config/api; do r+="$(curl -sk -b "$AJ2" -o /dev/null -w '%{http_code}' "$CB$x") "; done
[[ "$r" == "200 403 403 403 " ]] && ok "the auditor: the quarantine yes, viruses and keys no" || bad "auditor: $r"
rm -f "$AJ" "$AJ2"

echo "== ADR-0021: DMARC verdict; rules DMARC and SPF fail (the example domains publish p=reject and SPF -all)"
DM="$NONCE-dm"
dmarc_of() { sqlv "select v.result from verdicts v join messages m using (gw_id) where m.env_from = :'a' and v.source = 'dmarc';" "$1"; }
held_as_spam() {  # waits: is the message of this sender in the spam quarantine?
  for _ in $(seq 1 30); do
    [[ "$(sqlv "select count(*) from quarantine_items q join messages m using (gw_id) where m.env_from = :'a' and q.kind = 'spam' and q.state = 'held';" "$1")" == 1 ]] && return 0
    sleep 1
  done
  return 1
}
$MKMG settings set dmarc.check on --actor claude-verify >/dev/null
r=$(send_file "$IP" "$DM-forged@example.invalid" "$RCPT" "$TESTDATA/dkim-bad.eml" "$DM-forged")
if [[ "$r" == "250 250" ]] && f=$(sink_file "$DM-forged"); then
  h=$(sed -n 's/^X-MKMG-DMARC: //p' "$f" | tr -d '\r'); v=$(dmarc_of "$DM-forged@example.invalid")
  [[ "$h" == fail_reject && "$v" == fail_reject ]] && ok "forged From: $v, delivered while the rule is off" \
    || bad "forged From: header '$h', verdict '$v'"
else bad "forged From: $r, not in the sink"; fi
sed 's/^From: .*/From: <claude-verify@dnssec-failed.org>/' "$TESTDATA/clean.eml" > "$RULES_BAK.eml"
r=$(send_file "$IP" "$DM-dns@example.invalid" "$RCPT" "$RULES_BAK.eml" "$DM-dns"); v=""
[[ "$r" == "250 250" ]] && sink_file "$DM-dns" >/dev/null && v=$(dmarc_of "$DM-dns@example.invalid")
[[ "$v" == temperror ]] && ok "DNS failure: $v, the message is delivered" || bad "DNS failure: $r, verdict '$v'"
only_rule() {  # one of the two rules on and the other off, so a hit cannot come from the wrong one
  /opt/mkmg/current/venv/bin/python -I - "$RULES_BAK" "$RULES_BAK.ra" "$1" <<'PY'
import sys, yaml
d = yaml.safe_load(open(sys.argv[1], encoding="utf-8"))
for r in d["rules"]:
    if r["name"] in ("DMARC", "SPF fail"):
        r["enabled"] = r["name"] == sys.argv[3]
yaml.safe_dump(d, open(sys.argv[2], "w", encoding="utf-8"), allow_unicode=True, sort_keys=False)
PY
  $MKMG rules import "$RULES_BAK.ra" --apply --actor claude-verify >/dev/null
}
only_rule "DMARC" && ok "rule DMARC switched on" || bad "DMARC: rules import"
r=$(send_file "$IP" "$DM-rule@example.invalid" "$RCPT" "$TESTDATA/dkim-bad.eml" "$DM-rule")
[[ "$r" == "250 250" ]] && held_as_spam "$DM-rule@example.invalid" && [[ $(hit_of "$DM-rule@example.invalid" "DMARC") -ge 1 ]] \
  && ! grep -rlq -- "$DM-rule" "$SINK" \
  && ok "rule DMARC: forged message in the spam quarantine, not in the sink" || bad "rule DMARC: $r, not quarantined by it"
only_rule "SPF fail" && ok "rule SPF fail switched on, DMARC off" || bad "SPF fail: rules import"
$MKMG settings set spf.fail_action tag --actor claude-verify >/dev/null
for _ in $(seq 1 30); do  # the policy service reads the settings again within its refresh interval
  r=$(send_file "$IP" "$DM-spf@example.com" "$RCPT" "$TESTDATA/clean.eml" "$DM-spf"); [[ "$r" == 250* ]] && break; sleep 3
done
[[ "$r" == "250 250" ]] && held_as_spam "$DM-spf@example.com" && [[ $(hit_of "$DM-spf@example.com" "SPF fail") -ge 1 ]] \
  && ! grep -rlq -- "$DM-spf" "$SINK" \
  && ok "rule SPF fail: accepted, in the spam quarantine, not in the sink" || bad "rule SPF fail: $r, not quarantined by it"
$MKMG settings set spf.fail_action "$ORIG_SPF_ACT" --actor claude-verify >/dev/null
$MKMG settings set dmarc.check "$ORIG_DMARC" --actor claude-verify >/dev/null
rm -f "$RULES_BAK.eml"
$MKMG rules import "$RULES_BAK" --apply --actor claude-verify >/dev/null && ok "rules restored after DMARC" || bad "rules restore after DMARC"
$MKMG settings set mail.delivery_hosts "$ORIG_HOSTS" --actor claude-verify >/dev/null && $MKMG postfix apply >/dev/null

# custom SpamAssassin scores (20.12.2026): written to mkmg.cf, lint passes, spamd answers; a bad file is put back
SA_FILE=/etc/mail/spamassassin/mkmg.cf
$MKMG settings set spam.custom_scores "CLAUDE_VERIFY_NONE=2.5" --actor claude-verify >/dev/null
out=$($MKMG checks apply 2>&1); grep -qx 'score CLAUDE_VERIFY_NONE 2.5' "$SA_FILE" \
  && ok "custom score written and lint passed ($out)" || bad "custom score: $out"
systemctl is-active --quiet spamassassin && ok "spamassassin running after the custom score" || bad "spamassassin not active"
$MKMG settings set spam.custom_scores "$ORIG_SCORES" --actor claude-verify >/dev/null && $MKMG checks apply >/dev/null
! grep -q CLAUDE_VERIFY_NONE "$SA_FILE" && ok "custom score removed again" || bad "custom score left in $SA_FILE"

echo "== ADR-0033: Office macros: verdict, the rule; marks of the Tracking Center"
#needs: inbound to an existing
MC="$NONCE-mc"
macros_of() { sqlv "select v.result || ' ' || coalesce(v.detail, '') from verdicts v join messages m using (gw_id) where m.env_from = :'a' and v.source = 'macros';" "$1"; }
r=$(send_file 127.0.0.1 "$MC-off@example.org" "$RCPT" "$TESTDATA/macros.eml" "$MC-off")
if [[ "$r" == "250 250" ]] && f=$(sink_file "$MC-off"); then
  h=$(sed -n 's/^X-MKMG-Macros: //p' "$f" | tr -d '\r'); v=$(macros_of "$MC-off@example.org"); av=$(sed -n 's/^X-MKMG-Virus: //p' "$f" | tr -d '\r')
  [[ "$h" == found && "$v" == "found claude-old.doc | claude-pack.zip" && "$av" == clean ]] \
    && ok "macros found in a doc and in a docm inside a zip, antivirus $av" || bad "macros: header '$h', verdict '$v', antivirus '$av'"
  grep -q 'removed by the mail gateway' "$f" && bad "the rule Office macros acts while it is off" || ok "the rule is off: delivered as it was"
else bad "macros: $r, not in the sink"; fi
v=$(sqlv "select v.result from verdicts v join messages m using (gw_id) where m.env_from = :'a' and v.source = 'macros';" "$FROM" | sort | uniq -c | tr -s ' \n' ' ')
grep -q 'no_documents' <<<"$v" && ok "messages without documents: $v" || bad "messages without documents: '$v'"
/opt/mkmg/current/venv/bin/python -I - "$RULES_BAK" "$RULES_BAK.ra" <<'PY'
import sys, yaml
d = yaml.safe_load(open(sys.argv[1], encoding="utf-8"))
for r in d["rules"]:
    if r["name"] == "Office macros":
        r["enabled"] = True
yaml.safe_dump(d, open(sys.argv[2], "w", encoding="utf-8"), allow_unicode=True, sort_keys=False)
PY
$MKMG rules import "$RULES_BAK.ra" --apply --actor claude-verify >/dev/null && ok "rule Office macros switched on" || bad "macros: rules import"
r=$(send_file 127.0.0.1 "$MC-on@example.org" "$RCPT" "$TESTDATA/macros.eml" "$MC-on")
[[ "$r" == "250 250" ]] && f=$(sink_file "$MC-on") && [[ $(grep -c 'removed by the mail gateway' "$f") -ge 1 ]] && ! grep -q 'filename="claude-old.doc"\|filename="claude-pack.zip"' "$f" \
  && ok "rule Office macros: both attachments removed, the message delivered" || bad "rule Office macros: $r"
$MKMG rules import "$RULES_BAK" --apply --actor claude-verify >/dev/null && ok "rules restored after macros" || bad "rules restore after macros"
CJM="$RULES_BAK.cjm"; c_login "$CJM" claude-verify-admin "$CPW" >/dev/null
id=$(sqlv "select gw_id from messages where env_from = :'a';" "$MC-off@example.org"); TM=$(csrf_of "$CJM" "/tracking/$id")
label_of() { runuser -u mkmg -- psql -qtA -d mkmg -c "select coalesce(max(label || ' ' || source), 'none') from labels where gw_id = '$id'"; }
marks=""
for m in ham spam clear; do
  curl -sk -b "$CJM" -o /dev/null -d "csrf=$TM" -d "mark=$m" -d view=card "$CB/tracking/$id/mark"
  runuser -u mkmg -- $MKMG labels collect >/dev/null; marks+="$m: $(label_of); "
done
[[ "$marks" == "ham: ham console; spam: spam console; clear: none; " ]] && ok "marks become labels ($marks)" || bad "marks: $marks"
rm -f "$CJM"

echo "== ADR-0034: import of a backup of another gateway through the console; \"none of\" in a group"
PG="$NONCE-import"; CJG="$RULES_BAK.cjg"; PGF="$RULES_BAK.tgz"
PGK=/etc/mkmg/dkim/claude-verify-imp.key; PGS=$(setting dkim.sign)/$(setting dkim.selector)
/opt/mkmg/current/venv/bin/python -I - "$PGF" "$PG" "$RULES_BAK.dns" <<'PY'
import io, sys, tarfile
from cryptography.hazmat.primitives import serialization as ser
from cryptography.hazmat.primitives.asymmetric import rsa
from gw.mail import dkim_sign
path, tag = sys.argv[1:3]
key = rsa.generate_private_key(public_exponent=65537, key_size=2048).private_bytes(
    ser.Encoding.PEM, ser.PrivateFormat.PKCS8, ser.NoEncryption())
open(sys.argv[3], "w").write(dkim_sign.dns_record(key))
x = lambda s: "\\\\x" + s.encode().hex()
def table(name, cols, *rows):
    return f"COPY {name} ({cols}) FROM stdin;\n" + "".join("\t".join(map(str, r)) + "\n" for r in rows) + "\\.\n"
db = (table("objectgroup", "id, name, info, class", (1, f"{tag}-who", "", "who"), (2, f"{tag}-mark", "", "action"))
      + table("object", "id, objecttype, objectgroup_id, value", (1, 1001, 1, x(f"{tag}-not@example.org")),
              (2, 1001, 1, x(f"{tag}-nor@example.org")), (3, 4003, 2, x("X-Claude-Import:yes")))
      + table("objectgroup_attributes", "objectgroup_id, name, value", (1, "invert", x("1")))
      + table("rule", "id, name, priority, active, direction", (1, f"{tag}-rule", 90, 1, 0))
      + table("rulegroup", "objectgroup_id, rule_id, grouptype", (1, 1, 0), (2, 1, 4))
      + table("userprefs", "pmail, name, data, mtime", (f"{tag}-user@example.org", "WL", "friend@example.org", 1)))
def tar(files, mode):
    buf = io.BytesIO()
    with tarfile.open(fileobj=buf, mode=mode) as t:
        for name, data in files.items():
            i = tarfile.TarInfo(name); i.size = len(data); t.addfile(i, io.BytesIO(data))
    return buf.getvalue()
conf = ("section: mail\n\trelay 10.0.0.5\n\nsection: spamquar\n\tlifetime 77\n\n"
        "section: admin\n\tdkim_sign 1\n\tdkim_selector claude-verify-imp\n")
open(path, "wb").write(tar({"./config_backup.tar": tar({"etc/pmg/dkim/claude-verify-imp.private": key, "etc/pmg/pmg.conf": conf.encode()}, "w"), "./Proxmox_ruledb.sql": db.encode(),
                            "./version.txt": b"product: pmg-api\nversion: 8.2.0/claude\n"}, "w:gz"))
PY
PGB=$($MKMG rules export); PGQ=$(setting quarantine.retention_days); PGH=$(setting mail.inbound_next_hop)
c_login "$CJG" claude-verify-admin "$CPW" >/dev/null; PGT=$(csrf_of "$CJG" /config/import); PGU="$CB/config/import"
loc=$(curl -sk -b "$CJG" -o /dev/null -w '%{redirect_url}' --form-string "csrf=$PGT" -F "file=@$PGF;type=application/gzip" "$PGU"); job=${loc##*job=}
page=$(curl -sk -b "$CJG" "$PGU?job=$job")
[[ "$job" =~ ^[0-9a-f]{32}$ ]] && grep -q "$PG-rule" <<<"$page" && grep -q 'set:mail.inbound_next_hop' <<<"$page" && grep -q 'value="dkim-key"' <<<"$page" && ! grep -q 'PRIVATE KEY' <<<"$page" && [[ "$($MKMG rules export)" == "$PGB" && ! -e "$PGK" ]] \
  && ok "backup of another gateway read, the page shows it, nothing changed" || bad "import: upload '$loc'"
curl -sk -b "$CJG" -o /dev/null -d "csrf=$PGT" -d "job=$job" -d mode=add -d go=1 -d 'section[]=rules' -d 'section[]=lists' -d 'section[]=dkim' -d 'row[]=dkim-key' -d 'row[]=rule:1' -d 'row[]=list:welcome' \
  -d 'row[]=set:quarantine.retention_days' "$PGU/choose"
for step in backup key; do  # our own backup, then root puts the DKIM key in place, then everything else
  for _ in $(seq 1 120); do st=$(curl -sk -b "$CJG" "$PGU/state?job=$job"); [[ "$st" == *wait* ]] || break; sleep 1; done
  curl -sk -b "$CJG" -o /dev/null -d "csrf=$PGT" -d "job=$job" "$PGU/run"
done
PGN=$(sqlv "select count(*) from user_lists where owner like :'nonce';")
[[ "$st" == *ready* && "$PGN" == 1 && "$(setting quarantine.retention_days)" == "$PGQ" && "$(setting mail.inbound_next_hop)" == "$PGH" ]] \
  && $MKMG rules export | /opt/mkmg/current/venv/bin/python -I -c 'import sys, yaml
r = [r for r in yaml.safe_load(sys.stdin)["rules"] if r["name"] == sys.argv[1]]
sys.exit(not (len(r) == 1 and r[0]["enabled"] is False))' "$PG-rule" \
  && ok "imported after our own backup: the rule is off, 1 list entry; sections without a tick are untouched" || bad "import: state $st, list $PGN"
[[ "$(stat -c '%a %U:%G' "$PGK" 2>/dev/null)" == "640 root:mkmg" && "$($MKMG dkim show --selector claude-verify-imp)" == *"$(cat "$RULES_BAK.dns")" \
  && "$(setting dkim.sign)/$(setting dkim.selector)" == "$PGS" ]] \
  && { grep -rql 'PRIVATE KEY' /var/lib/mkmg/requests /var/lib/mkmg/requests-done; [[ $? -eq 1 ]]; } \
  && ok "the DKIM key of the other gateway is in place, 640 root:mkmg, its record in DNS is the same; no trace of it in the tasks" || bad "import: DKIM key"
rm -f "$PGK" "$RULES_BAK.dns"
PGD=$(grep -l '"kind": "backup", "actor": "web:claude-verify-admin"' /var/lib/mkmg/requests-done/*.json 2>/dev/null | tail -1); PGD=$(sed -n 's/.*backup OK: \([^ ]*\).*/\1/p' "${PGD:-/dev/null}")
[[ "$PGD" == *.tgz && -s "$PGD" ]] && $MKMG backup check "$PGD" >/dev/null && ok "the backup before the import is good: $PGD" || bad "backup before the import: '$PGD'"
[[ "$PGD" == *.tgz && -f "$PGD" && $(stat -c %Y "$PGD") -ge $START_EPOCH ]] && rm -f "$PGD" && $MKMG backup index >/dev/null  # it holds our test accounts
$MKMG rules export | /opt/mkmg/current/venv/bin/python -I -c 'import sys, yaml
d = yaml.safe_load(sys.stdin)
for r in d["rules"]:
    if r["name"] == sys.argv[1]: r["enabled"], r["priority"] = True, 100
yaml.safe_dump(d, sys.stdout, allow_unicode=True, sort_keys=False)' "$PG-rule" > "$RULES_BAK.ra"
$MKMG rules import "$RULES_BAK.ra" --apply --actor claude-verify >/dev/null || bad "import: rule on"
r1=$(smtp "$PORT_IN" "$PG-not@example.org" "$RCPT" "$PG-s-not"); r2=$(smtp "$PORT_IN" "$PG-yes@example.org" "$RCPT" "$PG-s-yes")
f1=$(sink_file "$PG-s-not"); f2=$(sink_file "$PG-s-yes")
[[ "$r1 $r2" == "250 250 250 250" && -n "$f1" && -n "$f2" ]] && ! grep -qi '^X-Claude-Import:' "$f1" && grep -qi '^X-Claude-Import: yes' "$f2" \
  && ok "\"none of\": the rule acts on every sender but those in the group" || bad "none of: $r1 / $r2, '$f1' '$f2'"
$MKMG rules import "$RULES_BAK" --apply --actor claude-verify >/dev/null; [[ "$($MKMG rules export)" == "$PGB" ]] && ok "rules restored after the import" || bad "rules restore after the import"
rm -f "$CJG" "$PGF"

echo "== ADR-0038: backup and restore through the console"
BKJ=$(mktemp); BKU="$CB/config/backup"; BKF="$RULES_BAK.mkmg"; BKDIR=$(setting backup.dir); BKKEY=/etc/mkmg/dkim/claude-verify-bk.key; BKP="claude-$CPW"
bk_state() { { runuser -u mkmg -- $MKMG backup db export; sha256sum /etc/mkmg/ad.secret /etc/mkmg/dkim/*.key /etc/mkmg/tls/* /var/lib/mkmg/tls/* 2>/dev/null; } | sha256sum | cut -c1-16; }
bk_names() { python3 -I -c 'import json; print(*[b["name"] for b in json.load(open("/var/lib/mkmg/backups.json"))["backups"]], sep="\n")'; }
bk_ours() {  # only names this run got itself: the one it made and the state before its restore
  { cat "$RULES_BAK.bkn"; [[ -n "${task:-}" ]] && grep -oE 'before it: mkmg-[0-9]{8}-[0-9]{6}[.]tgz' "/var/lib/mkmg/requests-done/$task.json" 2>/dev/null; } \
    | grep -oE 'mkmg-[0-9]{8}-[0-9]{6}[.]tgz' | sort -u
}
bk_post() { local what=$1; shift; curl -sk -b "$BKJ" --data-urlencode "csrf=$BKT" "$@" "$BKU$what"; }
c_login "$BKJ" claude-verify-admin "$CPW" >/dev/null; BKT=$(csrf_of "$BKJ" /config/backup)
(umask 077; echo "claude-verify $NONCE" > "$BKKEY"); chown root:mkmg "$BKKEY"; chmod 640 "$BKKEY"
systemctl stop mkmg-backup.timer  # a scheduled copy must not look like one of ours
task=""; : > "$RULES_BAK.bkn"; $MKMG backup index >/dev/null; bk_names | sort > "$RULES_BAK.bk0"
bk_post /create -o /dev/null
BKN=$(bk_names | sort | comm -13 "$RULES_BAK.bk0" -); [[ $(grep -c . <<<"$BKN") -eq 1 ]] && echo "$BKN" > "$RULES_BAK.bkn" || BKN=none
[[ "$BKN" == mkmg-*.tgz && "$(stat -c '%a %U' "$BKDIR/$BKN")" == "600 root" ]] && $MKMG backup check "$BKDIR/$BKN" >/dev/null \
  && ok "backup made from the console: $BKN, 600 root" || bad "backup from the console: '$BKN'"
runuser -u mkmg -- test -r /var/lib/mkmg/backups.json && [[ -s "$BKDIR/$BKN" ]] && ! runuser -u mkmg -- test -r "$BKDIR/$BKN" \
  && ok "the console reads the list, but not the backup itself" || bad "the backup is readable by the console, or the list is not"
BK0=$(bk_state)
$MKMG settings set quarantine.retention_days 77 --actor claude-verify >/dev/null; rm -f "$BKKEY"
sqlv "insert into user_lists (owner, kind, pattern, created_by, created_at) values (:'a', 'block', 'claude.example', 'claude-verify', now());" "$NONCE@example.org" >/dev/null
$MKMG rules export | /opt/mkmg/current/venv/bin/python -I -c 'import sys, yaml
d = yaml.safe_load(sys.stdin); d["rules"].pop()
yaml.safe_dump(d, sys.stdout, allow_unicode=True, sort_keys=False)' > "$RULES_BAK.ra"
$MKMG rules import "$RULES_BAK.ra" --apply --actor claude-verify >/dev/null
BK1=$(bk_state); page=$(curl -sk -b "$BKJ" "$BKU/open?name=$BKN")
[[ "$BK0" != "$BK1" && "$(bk_state)" == "$BK1" ]] && grep -q 'DKIM key: claude-verify-bk' <<<"$page" && grep -q '77 days' <<<"$page" \
  && ok "the page shows what a restore would change; nothing changed" || bad "preview of a restore ($BK0 / $BK1)"
loc=$(bk_post /restore -o /dev/null -w '%{redirect_url}' -d "name=$BKN" -d 'part[]=rules' -d 'part[]=config'); task=${loc##*id=}
for _ in $(seq 1 120); do st=$(curl -sk -b "$BKJ" "$BKU/state?id=$task"); [[ "$st" == *done* ]] && break; sleep 1; done
[[ "$(bk_state)" == "$BK0" && "$(stat -c '%a %U:%G' "$BKKEY")" == "640 root:mkmg" ]] && grep -q 'The backup is restored.' <<<"$(curl -sk -b "$BKJ" "$BKU/task?id=$task")" \
  && ok "restored: rules, lists, settings, accounts and keys are as in the backup ($BK0), the administrator stays signed in" \
  || bad "restore: $(bk_state) instead of $BK0, $st, $(tail -c 300 "/var/lib/mkmg/requests-done/$task.json")"
r=$(smtp "$PORT_IN" "$NONCE-bk@example.org" "$RCPT" "$NONCE-bk"); [[ "$r" == "250 250" && -n "$(sink_file "$NONCE-bk")" ]] \
  && ok "mail goes through after the restore" || bad "mail after the restore: $r"
bk_post /download -o "$BKF" -d "name=$BKN" --data-urlencode "password=$BKP" --data-urlencode "again=$BKP"
head -c 11 "$BKF" | grep -q MKMGBACKUP1 && ! grep -aq 'db.json' "$BKF" && ok "downloaded encrypted: $(stat -c %s "$BKF") B" || bad "download of a backup"
bk_post /delete -o /dev/null -d "name=$BKN"; gone=$([[ -e "$BKDIR/$BKN" ]] || echo yes)
curl -sk -b "$BKJ" -o /dev/null -F "csrf=$BKT" -F "password=$BKP" -F "file=@$BKF" "$BKU/upload"
[[ "$gone" == yes ]] && $MKMG backup check "$BKDIR/$BKN" >/dev/null && [[ -z "$(ls -A /var/lib/mkmg/backup-io)" ]] \
  && ! grep -rqF -- "$BKP" /var/lib/mkmg/requests /var/lib/mkmg/requests-done \
  && ok "deleted, uploaded again and good; no password and no file left behind" || bad "upload of a backup (gone '$gone')"
for n in $(bk_ours); do bk_post /delete -o /dev/null -d "name=$n"; done
[[ "$(bk_names | sort)" == "$(cat "$RULES_BAK.bk0")" ]] && ok "backups of this section deleted" || bad "backups left: $(bk_names | tr '\n' ' ')"
rm -f "$BKKEY" "$BKJ" "$BKF" "$RULES_BAK.bk0" "$RULES_BAK.bkn"; systemctl start mkmg-backup.timer
[[ "$($MKMG rules export)" == "$(cat "$RULES_BAK")" ]] || $MKMG rules import "$RULES_BAK" --apply --actor claude-verify >/dev/null
n=$(systemctl list-timers mkmg-backup.timer --no-legend | wc -l); [[ "$n" == 1 && "$(systemctl show -p NextElapseUSecRealtime --value mkmg-backup.timer)" == *":07:"* ]] \
  && ok "the backup timer runs every hour, the setting chooses which one" || bad "backup timer: $(systemctl list-timers mkmg-backup.timer --no-legend)"

echo "== ADR-0039: events to a syslog server or SIEM"
SY="$NONCE-sy"; SYD=$(mktemp -d /run/claude-verify-syslog.XXXXXX); SYU="$CB/config/syslog"; SYJ=$(mktemp)
sy_set() { $MKMG settings set "syslog.$1" "$2" --actor claude-verify >/dev/null; }
sy_wait() { local i; for i in $(seq 1 "${2:-60}"); do eval "$1" && return 0; sleep 1; done; return 1; }
sy_queue() { sqlv "select count(*) from events_out where :'a' = '';" ""; }
sy_ids() { cat "$SYD"/{tcp,tls,udp}.log 2>/dev/null | grep -aoE '"id": "[^"]+"' | cut -d'"' -f4; }  # one per event received
cat > "$SYD/receiver.py" <<'PY'
import socket, ssl, sys, threading
d, plain, tls = sys.argv[1], int(sys.argv[2]), int(sys.argv[3])
def keep(name, data):
    with open(f"{d}/{name}.log", "ab") as f: f.write(data)
def tcp(port, name, ctx=None):
    s = socket.create_server(("127.0.0.1", port))
    while True:
        c, _ = s.accept()
        try:
            c.settimeout(20)
            if ctx: c = ctx.wrap_socket(c, server_side=True)
            data = b""
            while part := c.recv(65536): data += part
            keep(name, data)
        except OSError as exc: keep("refused", f"{name}: {exc}\n".encode())
        finally: c.close()
ctx = ssl.SSLContext(ssl.PROTOCOL_TLS_SERVER); ctx.load_cert_chain(f"{d}/crt.pem", f"{d}/key.pem")
threading.Thread(target=tcp, args=(plain, "tcp"), daemon=True).start()
threading.Thread(target=tcp, args=(tls, "tls", ctx), daemon=True).start()
u = socket.socket(socket.AF_INET, socket.SOCK_DGRAM); u.bind(("127.0.0.1", plain))
while True: keep("udp", u.recv(65535) + b"\n")
PY
openssl req -x509 -newkey rsa:2048 -nodes -days 2 -subj "/CN=siem.example.local" -addext "subjectAltName=DNS:siem.example.local" \
  -keyout "$SYD/key.pem" -out "$SYD/crt.pem" 2>/dev/null
SYP=$(python3 -I -c 'import socket; s = [socket.create_server(("127.0.0.1", 0)) for _ in "ab"]; print(*[x.getsockname()[1] for x in s])'); SYT=${SYP#* }; SYP=${SYP% *}
sy_start() { python3 -I "$SYD/receiver.py" "$SYD" "$SYP" "$SYT" & SYPID=$!; sy_wait "ss -Hltn 'sport = :$SYP' | grep -q ." 10; }
sy_stop() { kill "$SYPID" 2>/dev/null; wait "$SYPID" 2>/dev/null; }
sy_mark() { SYA=$(sqlv "select coalesce(max(id), 0) from audit where :'a' = '';" ""); SYR=$(sqlv "select coalesce(max(id), 0) from rejects where :'a' = '';" ""); SYM=$(sqlv "select now() where :'a' = '';" ""); }
sy_expected() { sqlv "select 'audit-' || id from audit where id > $SYA union all select 'reject-' || id from rejects where id > $SYR
  union all select gw_id from messages where received_at > :'a' and outcome not in ('filtering', 'deferred');" "$SYM" | sort; }
sy_compare() {  # every record since the mark was received; prints "records received copies"
  sy_ids | sort > "$SYD/got"; sy_expected > "$SYD/want"
  echo "$(wc -l < "$SYD/want") $(sort -u "$SYD/got" | comm -12 "$SYD/want" - | wc -l) $(grep -cxFf "$SYD/want" "$SYD/got")"
}
systemctl is-active --quiet mkmg-syslog && ok "service mkmg-syslog runs" || bad "mkmg-syslog: $(systemctl is-active mkmg-syslog)"
if [[ "$ORIG_SY_ON" == on ]]; then bad "sending is already on in this lab: the section would take the owner's events, skipped"
else
sy_start && c_login "$SYJ" claude-verify-admin "$CPW" >/dev/null; SYC=$(csrf_of "$SYJ" /config/syslog)
sy_set host 127.0.0.1; sy_set port "$SYP"; sy_set protocol tcp; sy_set format json; sy_set send_postfix off
loc=$(curl -sk -b "$SYJ" -o /dev/null -w '%{redirect_url}' --data-urlencode "csrf=$SYC" "$SYU/test")
[[ "$loc" == *ok=event_sent ]] && grep -aq '"event": "test"' "$SYD/tcp.log" && [[ "$(sy_queue)" == 0 ]] \
  && ok "the button sends a test event; nothing waits while sending is off" || bad "test event: '$loc', waiting $(sy_queue)"
sy_set enabled on; sy_mark
r=$(smtp "$PORT_IN" "$SY-1@example.org" "$RCPT" "$SY-1"); r2=$(smtp "$PORT_IN" "$SY-2@example.org" "$NONCE-none@example.net" "$SY-2")
c_login "$(mktemp -p "$SYD")" claude-verify-admin "claude-wrong-$NONCE" >/dev/null; c_login "$(mktemp -p "$SYD")" "claude-typed-$NONCE" x >/dev/null
systemctl start mkmg-rejects.service; sink_file "$SY-1" >/dev/null; sy_wait '[[ "$(sy_queue)" == 0 ]]'; sleep 2; n=$(sy_compare)
[[ "$r" == "250 250" && "$r2" == *5* && "$n" =~ ^([0-9]+)\ ([0-9]+)\ ([0-9]+)$ ]] && ((BASH_REMATCH[1] >= 4 && BASH_REMATCH[1] == BASH_REMATCH[2] && BASH_REMATCH[2] == BASH_REMATCH[3])) \
  && ok "TCP: records, received, copies: $n" || bad "TCP: records, received, copies: $n ($r / $r2); missing: $(sort -u "$SYD/got" | comm -23 "$SYD/want" - | head -5 | tr '\n' ' ')"
grep -a '"event": "message.delivered"' "$SYD/tcp.log" | grep -aq "$SY-1@example.org" && grep -aq '"event": "reject"' "$SYD/tcp.log" && grep -aq '"event": "login.failed"' "$SYD/tcp.log" \
  && ok "a delivered message, a refusal and a failed sign-in are among them" || bad "kinds of events: $(grep -aoE '"event": "[^"]+"' "$SYD/tcp.log" | sort | uniq -c | tr '\n' ' ')"
sy_stop  # three messages while nobody listens: at least three events wait
for i in 1 2 3; do r=$(smtp "$PORT_IN" "$SY-d$i@example.org" "$RCPT" "$SY-d$i"); sink_file "$SY-d$i" >/dev/null || r="not delivered"; done
sy_wait 'grep -q "\"failing_since\": \"" /var/lib/mkmg/syslog-state.json' 30; w=$(sy_queue)
[[ "$r" == "250 250" ]] && ((w >= 3)) && curl -sk -b "$SYJ" "$SYU" | grep -q 'The server does not take events' \
  && ok "the server is down: mail goes on, $w events wait, the page says so" || bad "server down: $r, waiting $w, $(cat /var/lib/mkmg/syslog-state.json)"
sy_start; sy_wait '[[ "$(sy_queue)" == 0 ]]' 90; sleep 2; n=$(sy_compare)
[[ "$n" =~ ^([0-9]+)\ ([0-9]+)\ ([0-9]+)$ ]] && ((BASH_REMATCH[1] >= 7 && BASH_REMATCH[1] == BASH_REMATCH[2])) \
  && ok "the server is back: records, received, copies: $n" || bad "after the server came back: $n; missing: $(sort -u "$SYD/got" | comm -23 "$SYD/want" - | head -5 | tr '\n' ' ')"
! grep -aqF -e "$CPW" -e "claude-wrong-$NONCE" -e "claude-typed-$NONCE" "$SYD"/*.log && ok "no password and no typed unknown name in the events" || bad "a password or a typed name went out"
sy_set tls_ca "$(cat "$SYD/crt.pem")"; sy_set tls_name other.example.local; sy_set format cef; sy_set port "$SYT"; sy_set protocol tls
smtp "$PORT_IN" "$SY-t@example.org" "$RCPT" "$SY-t" >/dev/null; sink_file "$SY-t" >/dev/null
sy_wait 'grep -q "\"error\": \"certificate" /var/lib/mkmg/syslog-state.json' 60 && [[ ! -s "$SYD/tls.log" ]] && (($(sy_queue) > 0)) \
  && ok "TLS: a certificate with another name gets nothing" || bad "TLS with a wrong name: $(cat /var/lib/mkmg/syslog-state.json)"
sy_set tls_name siem.example.local; sy_wait '[[ "$(sy_queue)" == 0 ]]' 90; sleep 1
grep -a "$SY-t@example.org" "$SYD/tls.log" | grep -aq 'CEF:0|MK|MK MG|' && ok "TLS and CEF: the event came after the name was corrected" || bad "TLS/CEF: $(tail -c 300 "$SYD/tls.log")"
# the protocol first: TLS to the plain port would hang the sender for its whole timeout
sy_set protocol udp; sy_set format json; sy_set port "$SYP"; sy_set send_postfix on
# lines go from the place the service has marked in the log; after a refused attempt the mark comes later
sy_wait '[[ "$(sqlv "select count(*) from journal_cursors where name = :'"'"'a'"'"';" syslog-postfix)" == 1 ]]' 60 || bad "the Postfix log is not marked"
smtp "$PORT_IN" "$SY-u@example.org" "$RCPT" "$SY-u" >/dev/null; sink_file "$SY-u" >/dev/null
sy_wait 'grep -aq "postfix/.*from=<$SY-u@example.org>" "$SYD/udp.log" && grep -aq "\"sender\": \"$SY-u@example.org\"" "$SYD/udp.log"' 40 \
  && ok "UDP with the Postfix log: the event and the raw line" || bad "UDP: $(tail -n 3 "$SYD/udp.log" | cut -c1-200)"
sy_set enabled off; sy_wait '[[ "$(sy_queue)" == 0 && ! -e /var/lib/mkmg/syslog-state.json ]]' 40
sy_set host 127.0.0.1; [[ "$(sy_queue)" == 0 ]] && ok "switched off: nothing waits" || bad "switched off: $(sy_queue) waiting"
sy_stop; sy_back
fi
rm -rf "$SYD" "$SYJ"

echo "== ADR-0022: KAM rules in a second SpamAssassin: shadow, own score, influence, failure, updates"
KM="$NONCE-km"
kam_get() { sqlv "select v.$2 from verdicts v join messages m using (gw_id) where m.env_from = :'a' and v.source = '${3:-kam}';" "$1"; }
kam_set() { $MKMG settings set "$1" "$2" --actor claude-verify >/dev/null; }
[[ "$(systemctl is-enabled sa-update.timer 2>/dev/null)" == masked ]] && ! systemctl is-failed --quiet sa-update.timer && systemctl is-active --quiet mkmg-spamrules.timer \
  && ok "rule updates by mkmg-spamrules.timer, the timer of the package is masked" || bad "timers of the rule updates"
kam_set kam.scores ""; kam_set kam.mode shadow
out=$($MKMG checks apply 2>&1); systemctl is-active --quiet mkmg-spamd-kam && ok "KAM shadow: $(tail -1 <<<"$out" | tail -c 60)" || bad "KAM shadow: $out"
out=$($MKMG spamrules status 2>&1); n=$(sed -n 's/^ "rules_listed": \([0-9]*\).*/\1/p' <<<"$out")
((${n:-0} > 500)) && ok "rule list for the console: $n rules" || bad "rule list: $out"
r=$(smtp "$PORT_IN" "$KM-shadow@example.org" "$RCPT" "$KM-shadow 12345"); f=$(sink_file "$KM-shadow")
main=$(kam_get "$KM-shadow@example.org" score spam); extra=$(kam_get "$KM-shadow@example.org" score); names=$(kam_get "$KM-shadow@example.org" detail)
[[ "$r" == "250 250" && -n "$f" && -n "$extra" ]] && grep -q '^X-MKMG-KAM: ' "$f" \
  && ok "shadow: delivered, main score $main, KAM adds $extra ($names)" || bad "shadow: $r, kam '$extra' ($names)"
rule=$(tr ',' '\n' <<<"$names" | awk '/^[A-Z]/ && !/\*$/{print; exit}')
if [[ -n "$rule" ]]; then  # 50 points for a rule this message hits: only the mode decides what happens to it
  kam_set kam.scores "$rule=50"; $MKMG checks apply >/dev/null 2>&1
  r=$(smtp "$PORT_IN" "$KM-own@example.org" "$RCPT" "$KM-own 12345"); f=$(sink_file "$KM-own")
  got=$(kam_get "$KM-own@example.org" score); after=$(kam_get "$KM-own@example.org" score spam)
  [[ -n "$f" ]] && awk -v g="${got:-0}" 'BEGIN{exit !(g > 45)}' && [[ "$after" == "$main" ]] \
    && ok "own score $rule=50: KAM adds $got, the main score is still $after, in shadow it is delivered" || bad "own score in shadow: $r, kam '$got', main '$after'"
  kam_set kam.mode on; $MKMG checks apply >/dev/null 2>&1
  r=$(smtp "$PORT_IN" "$KM-on@example.org" "$RCPT" "$KM-on 12345")
  for _ in $(seq 1 30); do n=$(hit_of "$KM-on@example.org" "Spam high"); ((${n:-0} > 0)) && break; sleep 1; done
  [[ "$r" == "250 250" ]] && ((${n:-0} > 0)) && ! grep -rlq -- "$KM-on" "$SINK" \
    && ok "KAM on: the same message is stopped by the rule Spam high" || bad "KAM on: $r, hits of Spam high: ${n:-0}"
else bad "no KAM rule hit the probe message: own score and influence not checked"; fi
kam_set kam.timeout_seconds 3
systemctl kill -s STOP mkmg-spamd-kam; t0=$(date +%s)  # it hangs: the port accepts, nobody answers
r=$(smtp "$PORT_IN" "$KM-hang@example.org" "$RCPT" "$KM-hang 12345"); f=$(sink_file "$KM-hang"); t1=$(date +%s)
systemctl kill -s CONT mkmg-spamd-kam
[[ "$r" == "250 250" && -n "$f" && "$(kam_get "$KM-hang@example.org" result)" == error ]] && ((t1 - t0 < 30)) \
  && ok "KAM hangs: delivered without it in $((t1 - t0)) s, verdict error" || bad "KAM hangs: $r, $((t1 - t0)) s"
kam_set kam.timeout_seconds "$ORIG_KAM_T"
systemctl stop mkmg-spamd-kam
r=$(smtp "$PORT_IN" "$KM-down@example.org" "$RCPT" "$KM-down 12345"); f=$(sink_file "$KM-down")
[[ "$r" == "250 250" && -n "$f" && "$(kam_get "$KM-down@example.org" result)" == error ]] \
  && ok "KAM service stopped: delivered without it, verdict error" || bad "KAM stopped: $r, $(kam_get "$KM-down@example.org" result)"
v0=$($MKMG spamrules status | python3 -I -c 'import json,sys; s=json.load(sys.stdin).get("stock",{}); print(s.get("version"), s.get("previous"))')
if [[ "$v0" != *None* ]]; then  # there and back: the rules in use are the same after it
  $MKMG spamrules rollback --channel stock >/dev/null 2>&1; v1=$(sed -n 's/^# UPDATE version //p' /var/lib/spamassassin/[0-9]*/updates_spamassassin_org.cf)
  $MKMG spamrules rollback --channel stock >/dev/null 2>&1; v2=$(sed -n 's/^# UPDATE version //p' /var/lib/spamassassin/[0-9]*/updates_spamassassin_org.cf)
  [[ "$v1 $v2" == "${v0#* } ${v0% *}" ]] && systemctl is-active --quiet spamassassin && ok "stock rules: ${v0% *} -> $v1 -> $v2, spamassassin running" \
    || bad "stock rules back and forth: $v0, then $v1, $v2"
else ok "stock rules: no previous version yet, going back not checked ($v0)"; fi
out=$($MKMG spamrules update 2>&1) && ok "rules updated by hand: $(tr '\n' ';' <<<"$out")" || bad "spamrules update: $out"
kam_set kam.scores "$ORIG_KAM_SCORES"; kam_set kam.mode off; $MKMG checks apply >/dev/null 2>&1
if systemctl is-active --quiet mkmg-spamd-kam || ss -Hltn 'sport = :10027' | grep -q .; then bad "KAM off: still running"
else ok "KAM off: stopped, port 10027 free"; fi
r=$(smtp "$PORT_IN" "$KM-off@example.org" "$RCPT" "$KM-off 12345"); f=$(sink_file "$KM-off")
[[ -n "$f" && -z "$(kam_get "$KM-off@example.org" result)" ]] && ! grep -q '^X-MKMG-KAM' "$f" \
  && ok "KAM off: no verdict and no header" || bad "KAM off: $r"
kam_set kam.mode "$ORIG_KAM"; $MKMG checks apply >/dev/null 2>&1

# Tables of Postfix itself: EL10 has no hash/btree, and local(8) refuses a mailbox limit below the message limit
echo "== Postfix tables: postscreen cache, aliases, mail to the host itself"
#needs: stage 4: 
#needs: SPF fail from an outside
[[ -s /var/lib/postfix/postscreen_cache.lmdb ]] \
  && journalctl -t postfix/postscreen --since "@$START_EPOCH" -o cat --no-pager | grep -c '^PASS OLD' >/dev/null \
  && ok "postscreen remembers clients (PASS OLD)" || bad "postscreen cache"
[[ -n "$(postmap -q postmaster lmdb:/etc/aliases)" ]] && ok "aliases readable" || bad "aliases"
printf 'Subject: claude-verify local\n\nx\n' | sendmail.postfix -f '<>' "$NONCE-none@localhost"
for _ in $(seq 1 30); do
  n=$(journalctl -t postfix/local --since "@$START_EPOCH" -o cat --no-pager | grep -- "$NONCE-none@localhost" | grep -c 'status=bounced (unknown user')
  [[ "$n" == 1 ]] && break; sleep 1
done
[[ "$n" == 1 ]] && ok "local(8) works: an unknown local user is refused, not deferred" || bad "local(8): $n"
for q in $(postqueue -j | NONCE="$NONCE" python3 -I -c 'import json, os, sys
for m in map(json.loads, sys.stdin):
    if any(r["address"] == os.environ["NONCE"] + "-none@localhost" for r in m["recipients"]): print(m["queue_id"])'); do postsuper -d "$q" >/dev/null 2>&1; done
n=$(journalctl --since "@$START_EPOCH" -o cat --no-pager | grep -c 'unsupported dictionary type')
[[ "$n" == 0 ]] && ok "no unsupported table types in the log" || bad "unsupported table types: $n lines"
out=$(D="$OURDOM" IP="$IP" OK="$RCPT" FROM="$NONCE-local@example.org" python3 -I - <<'P'
import os, smtplib
e, ip = os.environ, os.environ["IP"]
def ask(sender, *rcpts):
    s = smtplib.SMTP(ip, int(__import__("os").environ["PORT_IN"]), timeout=30, local_hostname="claude.invalid", source_address=(ip, 0))
    s.ehlo()
    codes = [s.docmd("MAIL", f"FROM:<{sender}>")[0]] + [s.docmd("RCPT", f"TO:<{r}>")[0] for r in rcpts]
    s.quit()
    return codes
print(*ask("", e["OK"], e["OK"] + "."), "/", *ask(e["FROM"], "root@localhost", "postmaster", f"root@[{ip}]",
      "root%localhost", '"root@localhost"', "x@claude-sub." + e["D"], "PostMaster"))
P
)
[[ "$out" =~ ^250\ 250\ 250\ /\ 250(\ (504|550|554)){7}$ ]] \
  && ok "port 25: our mailbox yes; the host itself and a subdomain that is not listed no ($out)" || bad "port 25 local/subdomain: $out"
# DNS blocklists (20.12.2026): a catalogue entry reaches postscreen with its codes and weight, then goes back
ZEN='zen.spamhaus.org=127.0.0.[2..11]*3'
$MKMG settings set dnsbl.sites "$ZEN" --actor claude-verify >/dev/null
$MKMG settings set dnsbl.threshold 3 --actor claude-verify >/dev/null
out=$($MKMG postfix apply 2>&1)
[[ "$(postconf -h postscreen_dnsbl_sites)" == "$ZEN" && "$(postconf -h postscreen_dnsbl_threshold)" == "3" ]] \
  && ok "DNSBL entry with return codes and weight in postscreen ($(tail -1 <<<"$out"))" || bad "DNSBL: $out"
t=$(dig +short +time=10 +tries=2 @127.0.0.1 -p 5353 2.0.0.127.zen.spamhaus.org A | tr '\n' ' ')
# 127.0.0.x: listed; 127.255.255.x: Spamhaus refuses this resolver (dns.mode forward) — outside the return codes,
# so it never counts as a listing (the reason the codes are there)
if grep -q '127\.0\.0\.2' <<<"$t"; then ok "own resolver answers the Spamhaus test point ($t)"
elif grep -q '127\.255\.255\.' <<<"$t"; then ok "Spamhaus refuses this resolver ($t, dns.mode $(setting dns.mode)): an error code outside 127.0.0.[2..11]"
else bad "Spamhaus test point: '$t'"; fi
$MKMG settings set dnsbl.sites "$ORIG_DNSBL" --actor claude-verify >/dev/null
$MKMG settings set dnsbl.threshold "$ORIG_DNSBL_T" --actor claude-verify >/dev/null
$MKMG postfix apply >/dev/null
# postfix writes the entries with ", ", the setting keeps them with spaces
[[ "$(postconf -h postscreen_dnsbl_sites | sed 's/, */ /g')" == "$(tr -s ' ,' ' ' <<<"$ORIG_DNSBL" | sed 's/ $//')" ]] \
  && ok "DNSBL back to '$ORIG_DNSBL'" || bad "DNSBL not restored"

echo "== stage 7: labels and the model in shadow (never changes a decision)"
S7="$NONCE-s7"; MODEL=/var/lib/mkmg/model/claude-verify.json
out=$($MKMG labels collect 2>&1) && ok "labels collect: $out" || bad "labels collect: $out"
out=$($MKMG model train --dry-run 2>&1); grep -q "^labels [0-9]*: train" <<<"$out" \
  && ok "model train --dry-run reports raw numbers ($(head -1 <<<"$out"))" || bad "model train: $out"
install -d -o mkmg -g mkmg -m 755 /var/lib/mkmg/model
/opt/mkmg/current/venv/bin/python -I - "$MODEL" <<'PY' && ok "synthetic model written (claude-verify)" || bad "synthetic model"
import sys
from pathlib import Path
from gw.model import logistic
rows = [({"bias": 1.0, "sa_score": (0.6 if i % 3 else 0.1)}, 1 if i % 3 else 0) for i in range(40)]
model, _ = logistic.fit(rows)
logistic.save(model, Path(sys.argv[1]))
PY
chmod 644 "$MODEL"
$MKMG settings set model.path "$MODEL" --actor claude-verify >/dev/null
$MKMG settings set model.shadow on --actor claude-verify >/dev/null
r=$(smtp "$PORT_IN" "$S7@example.org" "$RCPT" "$S7-clean"); f=$(sink_file "$S7-clean") \
  && grep -q '^X-MKMG-Model: \(ham\|spam\) [0-9.]* shadow' "$f" && ok "shadow verdict in the header, delivered ($r)" \
  || bad "shadow header missing ($r)"
n=$(runuser -u mkmg -- psql -qtA -d mkmg -c "select count(*) from verdicts v join messages m using (gw_id) where v.source = 'model' and m.env_from = '$S7@example.org'")
[[ "$n" == "1" ]] && ok "shadow verdict stored (1)" || bad "shadow verdict rows: $n"
echo '{"kind": "broken"' > "$MODEL"
r=$(smtp "$PORT_IN" "$S7-b@example.org" "$RCPT" "$S7-broken"); f=$(sink_file "$S7-broken") \
  && grep -q '^X-MKMG-Model: error' "$f" && ok "broken model file: delivered anyway, verdict error ($r)" \
  || bad "broken model: $r"
$MKMG settings set model.shadow "$ORIG_MODEL_SHADOW" --actor claude-verify >/dev/null
$MKMG settings set model.path "$ORIG_MODEL_PATH" --actor claude-verify >/dev/null
rm -f "$MODEL"

echo "== ADR-0018: learning port (spam samples, never delivered), model tasks of the console"
out=$(runuser -u mkmg -- $MKMG model candidate 2>&1); rc=$?
# rc 0: candidate written; rc 1: too few labels (the lab has none) — both are an answer, anything else is not
[[ "$rc" =~ ^[01]$ ]] && grep -q '^labels [0-9]* (spam [0-9]*), candidate ' <<<"$out" \
  && [[ -s /var/lib/mkmg/model/last_train.json ]] \
  && ok "training task as the root helper runs it (rc $rc): $(tail -1 <<<"$out")" || bad "model candidate rc $rc: $out"
$MKMG settings set learn.networks "127.0.0.1" --actor claude-verify >/dev/null
$MKMG settings set learn.enabled on --actor claude-verify >/dev/null
out=$($MKMG postfix apply 2>&1)
for _ in $(seq 1 10); do ss -ltnH "sport = :$LEARN_PORT" | grep -q . && break; sleep 1; done
ss -ltnH "sport = :$LEARN_PORT" | grep -q . && ok "learning port $LEARN_PORT listening ($(tail -1 <<<"$out"))" \
  || bad "learning port $LEARN_PORT not listening: $out"
if [[ -f /etc/mkmg/firewall-ports ]]; then
  firewall-cmd --list-ports | grep -qw "$LEARN_PORT/tcp" && ok "firewall: $LEARN_PORT/tcp opened (no reload)" \
    || bad "firewall: $LEARN_PORT/tcp not open"
fi
LS="$NONCE-learn"; since=$(date '+%Y-%m-%d %H:%M:%S')
r=$(smtp "$LEARN_PORT" "$LS@example.org" "$RCPT" "$LS")
n=0
for _ in $(seq 1 60); do
  n=$(runuser -u mkmg -- psql -qtA -d mkmg -c "select count(*) from labels where source = 'port' and label = 'spam' and id > $LEARN_MAXID")
  [[ "$n" == "1" ]] && break; sleep 1
done
[[ "$n" == "1" ]] && ok "sample became 1 spam label, source port ($r)" || bad "learning port labels: $n ($r)"
f=$(runuser -u mkmg -- psql -qtA -d mkmg -c "select features from labels where source = 'port' and id > $LEARN_MAXID")
! grep -qi "synthetic\|$NONCE" <<<"$f" && grep -q 'sa_score' <<<"$f" \
  && ok "label keeps check results only, no text" || bad "label features: $(cut -c1-120 <<<"$f")"
sleep 3; ! grep -rqF -- "$LS" "$SINK" 2>/dev/null && ok "sample not delivered (sink)" || bad "sample reached the sink"
for _ in $(seq 1 30); do journalctl --since "$since" -q 2>/dev/null | grep -c 'mkmg-learn .*result=learnt' >/dev/null && break; sleep 1; done
journalctl --since "$since" -q 2>/dev/null | grep -c 'mkmg-learn .*result=learnt' >/dev/null \
  && ok "journal: mkmg-learn result=learnt" || bad "no mkmg-learn line in the journal"
r=$(python3 -I - "$LEARN_PORT" <<'PY'
import smtplib, sys
s = smtplib.SMTP("127.0.0.1", int(sys.argv[1]), timeout=30); s.ehlo("verify.example.org")
s.mail("x@example.org"); print(s.rcpt("y@example.org")[0]); s.quit()
PY
)
[[ "$r" == "250" ]] && ok "learning port: an allowed client is accepted (250)" || bad "allowed client: $r"
$MKMG settings set learn.networks "192.0.2.1" --actor claude-verify >/dev/null; $MKMG postfix apply >/dev/null
r=$(python3 -I - "$LEARN_PORT" "$NONCE" <<'PY'
import smtplib, sys
s = smtplib.SMTP("127.0.0.1", int(sys.argv[1]), timeout=30); s.ehlo("verify.example.org")
s.mail(sys.argv[2] + "-learn@example.org"); print(s.rcpt("y@example.org")[0]); s.quit()
PY
)
[[ "$r" =~ ^5 ]] && ok "learning port: a client not in the list is refused ($r)" || bad "foreign client: $r"
$MKMG settings set learn.networks "$ORIG_LEARN_NETS" --actor claude-verify >/dev/null
$MKMG settings set learn.enabled "$ORIG_LEARN" --actor claude-verify >/dev/null
$MKMG postfix apply >/dev/null; sleep 2
! ss -ltnH "sport = :$LEARN_PORT" | grep -q . && ok "learning port closed again" || bad "learning port still listening"
if [[ -f /etc/mkmg/firewall-ports ]]; then
  ! firewall-cmd --list-ports | grep -qw "$LEARN_PORT/tcp" && ok "firewall: $LEARN_PORT/tcp closed again" \
    || bad "firewall: $LEARN_PORT/tcp still open"
fi

echo "== ADR-0031: normal mail teaches the model: the second learning port, the list of senders"
$MKMG settings set learn.networks "127.0.0.1" --actor claude-verify >/dev/null
$MKMG settings set learn.ham_enabled on --actor claude-verify >/dev/null
out=$($MKMG postfix apply 2>&1)
for _ in $(seq 1 10); do ss -ltnH "sport = :$HAM_PORT" | grep -q . && break; sleep 1; done
ss -ltnH "sport = :$HAM_PORT" | grep -q . && { [[ "$ORIG_LEARN" == on ]] || ! ss -ltnH "sport = :$LEARN_PORT" | grep -q .; } \
  && ok "port $HAM_PORT for normal mail listens, the spam one is as it was" || bad "ham port: $out"
[[ ! -f /etc/mkmg/firewall-ports ]] || { firewall-cmd --list-ports | grep -qw "$HAM_PORT/tcp" && ok "firewall: $HAM_PORT/tcp opened" || bad "firewall: $HAM_PORT/tcp not open"; }
LH="$NONCE-ham"; since=$(date '+%Y-%m-%d %H:%M:%S')
r=$(smtp "$HAM_PORT" "$LH@example.org" "$RCPT" "$LH")
ham_labels() { runuser -u mkmg -- psql -qtA -d mkmg -c "select count(*) from labels where source = 'hamport' and label = 'ham' and id > $LEARN_MAXID"; }
for _ in $(seq 1 60); do [[ "$(ham_labels)" == 1 ]] && break; sleep 1; done
[[ "$(ham_labels)" == 1 ]] && ok "sample became 1 not-spam label, source hamport ($r)" || bad "ham labels: $(ham_labels) ($r)"
python3 -I - "$HAM_PORT" "$LH-v@example.org" "$RCPT" <<'PY'
import smtplib, sys
port, sender, rcpt = sys.argv[1:4]
s = smtplib.SMTP("127.0.0.1", int(port), timeout=60); s.ehlo("verify.example.org")
s.sendmail(sender, [rcpt], b"Subject: claude-verify\r\n\r\nX5O!P%@AP[4\\PZX54(P^)7CC)7}$" + b"EICAR-STANDARD-ANTIVIRUS-TEST-FILE!$H+H*\r\n"); s.quit()
PY
for _ in $(seq 1 60); do journalctl --since "$since" -q 2>/dev/null | grep -c 'mkmg-learn .*result=skipped (virus)' >/dev/null && break; sleep 1; done
journalctl --since "$since" -q 2>/dev/null | grep -c 'mkmg-learn .*result=skipped (virus)' >/dev/null && [[ "$(ham_labels)" == 1 ]] \
  && ok "a virus is not learnt as normal mail" || bad "virus on the ham port: labels $(ham_labels)"
! grep -rqF -- "$LH" "$SINK" 2>/dev/null && ok "samples not delivered (sink)" || bad "ham sample reached the sink"
$MKMG settings set learn.ham_enabled "$ORIG_HAM" --actor claude-verify >/dev/null
$MKMG settings set learn.networks "$ORIG_LEARN_NETS" --actor claude-verify >/dev/null
$MKMG postfix apply >/dev/null; sleep 2
[[ "$ORIG_HAM" == on ]] || { ! ss -ltnH "sport = :$HAM_PORT" | grep -q . && ok "port $HAM_PORT closed again" || bad "port $HAM_PORT still listening"; }
LK="gw-cv-${NONCE#claude-verify-}"  # gw_id is at most 32 characters
# the list of senders: three records, only the confirmed one of a listed sender counts
runuser -u mkmg -- psql -qtA -d mkmg -v ON_ERROR_STOP=1 -v n="$NONCE" -v k="$LK" <<'SQL' >/dev/null || bad "synthetic records for the list"
insert into messages (gw_id, received_at, port, direction, env_from, size)
  select :'k' || x, now(), 25, 'in', :'n' || x || '@' || d, 2000
  from (values ('-l1', 'list.example.org'), ('-l2', 'list.example.org'), ('-l3', 'other.example.org')) v(x, d);
insert into verdicts (gw_id, source, result, at)
  select :'k' || x, 'spf', r, now() from (values ('-l1', 'pass'), ('-l2', 'fail'), ('-l3', 'pass')) v(x, r);
SQL
list_labels() { echo "select coalesce(string_agg(right(gw_id, 2), ' ' order by gw_id), '') from labels where source = 'senders' and gw_id like :'n';" \
  | runuser -u mkmg -- psql -qtA -d mkmg -v n="$LK%"; }
others() { runuser -u mkmg -- psql -qtA -d mkmg -c "select count(*) from labels where source = 'senders' and gw_id not like '$LK%'"; }
runuser -u mkmg -- $MKMG labels collect >/dev/null; others_before=$(others)  # the owner's list and labels stay
$MKMG settings set learn.senders "$ORIG_SENDERS list.example.org" --actor claude-verify >/dev/null
runuser -u mkmg -- $MKMG labels collect >/dev/null; got=$(list_labels)
[[ "$got" == l1 ]] && ok "list of senders: only the confirmed message of a listed sender became a label" || bad "list labels: '$got'"
$MKMG settings set learn.senders "$ORIG_SENDERS" --actor claude-verify >/dev/null
runuser -u mkmg -- $MKMG labels collect >/dev/null; got=$(list_labels)
[[ -z "$got" ]] && ok "a sender taken off the list takes its labels along" || bad "labels left: '$got'"
[[ "$(others)" == "$others_before" ]] && ok "labels of the owner's senders untouched ($others_before)" || bad "owner's labels: $others_before → $(others)"

echo "== ADR-0032: mail ports and the console port are settings"
free_port() { local p; for p in $(seq "$1" $(($1 + 50))); do ss -HltnO "sport = :$p" | grep -q . || { echo "$p"; return; }; done; }
NEW_IN=$(free_port 20250); NEW_OUT=$(free_port 20350); NEW_CON=$(free_port 20450)
out=$(runuser -u mkmg -- $MKMG settings set mail.port_out "$ORIG_IN" --actor claude-verify 2>&1) \
  && bad "two purposes on one port were accepted" || ok "one port for two purposes is refused"
$MKMG settings set mail.port_out 2526 --actor claude-verify >/dev/null
out=$($MKMG postfix apply 2>&1); rc=$?
[[ $rc -ne 0 ]] && ss -Hltn "sport = :$ORIG_OUT" | grep -q . && ok "a port of another service is refused, mail goes on: $(tail -1 <<<"$out")" || bad "busy port: rc $rc $out"
$MKMG settings set mail.port_in "$NEW_IN" --actor claude-verify >/dev/null
$MKMG settings set mail.port_out "$NEW_OUT" --actor claude-verify >/dev/null
out=$($MKMG postfix apply 2>&1); rc=$?; PORT_IN=$NEW_IN; PORT_OUT=$NEW_OUT
for _ in $(seq 1 15); do ss -Hltn "sport = :$NEW_IN" | grep -q . && ss -Hltn "sport = :$NEW_OUT" | grep -q . && break; sleep 1; done
sleep 2; ! ss -Hltn "( sport = :$ORIG_IN or sport = :$ORIG_OUT )" | grep -q . && [[ $rc -eq 0 ]] \
  && ok "Postfix listens on $NEW_IN and $NEW_OUT, the previous ports are closed" || bad "ports: rc $rc $out"
if [[ -f /etc/mkmg/firewall-ports ]]; then
  fw=" $(firewall-cmd --list-ports) "
  [[ "$fw" == *" $NEW_IN/tcp "* && "$fw" == *" $NEW_OUT/tcp "* && "$fw" != *" $ORIG_IN/tcp "* && "$fw" != *" $ORIG_OUT/tcp "* ]] \
    && ok "firewall follows the ports (no reload)" || bad "firewall:$fw"
fi
if selinuxenabled 2>/dev/null; then
  semanage port -l | grep '^smtp_port_t' | grep -qw "$NEW_OUT" && ok "SELinux: $NEW_OUT is a mail port" || bad "SELinux: $NEW_OUT not labelled"
fi
PM="$NONCE-ports"
r=$(smtp "$PORT_IN" "$PM-in@example.org" "$RCPT" "$PM-in"); f=$(sink_file "$PM-in") && [[ "$r" == "250 250" ]] && ok "inbound on the new port delivered" || bad "inbound on $PORT_IN: $r"
r=$(smtp "$PORT_IN" "$PM-in@example.org" "$NONCE@example.net" "$PM-x"); [[ "$r" == 5* ]] && ok "the new inbound port is no open relay: $r" || bad "relay: $r"
r=$(smtp "$PORT_OUT" "$PM-out@example.org" "claude-ext@example.net" "$PM-out"); f=$(sink_file "$PM-out") && [[ "$r" == "250 250" ]] \
  && ok "outbound on the new port: an outside recipient is accepted and delivered" || bad "outbound on $PORT_OUT: $r"
got=$(echo "select string_agg(direction || ':' || port, ' ' order by direction) from messages where env_from like :'n';" | runuser -u mkmg -- psql -qtA -d mkmg -v n="$PM%")
[[ "$got" == "in:$NEW_IN out:$NEW_OUT" ]] && ok "records keep the direction and the port ($got)" || bad "records: $got"
$MKMG settings set mail.port_in "$ORIG_IN" --actor claude-verify >/dev/null
$MKMG settings set mail.port_out "$ORIG_OUT" --actor claude-verify >/dev/null
out=$($MKMG postfix apply 2>&1); PORT_IN=$ORIG_IN; PORT_OUT=$ORIG_OUT
for _ in $(seq 1 15); do ss -Hltn "sport = :$PORT_IN" | grep -q . && ss -Hltn "sport = :$PORT_OUT" | grep -q . && break; sleep 1; done
r=$(smtp "$PORT_IN" "$PM-back@example.org" "$RCPT" "$PM-back"); sink_file "$PM-back" >/dev/null && [[ "$r" == "250 250" ]] \
  && ok "previous ports are back, mail goes" || bad "ports back: $r $out"

ask_port() { runuser -u mkmg -- /opt/mkmg/current/venv/bin/python3 -I -c 'import sys
from gw import rootreq
rootreq.submit("/var/lib/mkmg", "port-apply", {"port": int(sys.argv[1])}, "claude-verify")' "$1"; }
con_up() { for _ in $(seq 1 60); do curl -sk "https://127.0.0.1:$1/health" | grep -q '"console"' && return 0; sleep 1; done; return 1; }
wait_phase() { for _ in $(seq 1 60); do grep -q "\"phase\": \"$1\"" /etc/mkmg/net/console.json 2>/dev/null && return 0; sleep 1; done; return 1; }
# open pages of a browser: one idle connection before TLS, one after a request; the move must not wait for them
python3 -I - "$ORIG_CONSOLE_PORT" <<'PY' &
import socket, ssl, sys, time
a = ("127.0.0.1", int(sys.argv[1]))
raw = socket.create_connection(a)
c = ssl.create_default_context(); c.check_hostname = False; c.verify_mode = ssl.CERT_NONE
s = c.wrap_socket(socket.create_connection(a)); s.sendall(b"GET /health HTTP/1.1\r\nHost: x\r\n\r\n"); s.recv(4096)
time.sleep(60)
PY
IDLE=$!; sleep 1; t0=$(date +%s)
(cd /tmp && ask_port "$NEW_CON")
con_up "$NEW_CON"; t1=$(date +%s); kill "$IDLE" 2>/dev/null; wait "$IDLE" 2>/dev/null
((t1 - t0 <= 12)) && ok "open browser connections do not hold the move ($((t1 - t0)) s)" || bad "the move took $((t1 - t0)) s"
con_up "$NEW_CON" && wait_phase pending && ! ss -Hltn "sport = :$ORIG_CONSOLE_PORT" | grep -q . \
  && ok "console moved to $NEW_CON, waits for a sign-in there" || bad "console on $NEW_CON: $(cat /etc/mkmg/net/console.json 2>&1)"
systemctl is-active --quiet mkmg-console-port.timer && ok "the return is scheduled" || bad "no return timer"
for u in "login?out=1" dashboard; do curl -sk -o /dev/null "https://127.0.0.1:$NEW_CON/$u"; done; sleep 3
[[ -n "$(pending_port)" ]] && ok "a visitor who did not sign in confirms nothing" || bad "confirmed without a sign-in"
$MKMG console-port settle --id "$(pending_port)" >/dev/null 2>&1
con_up "$ORIG_CONSOLE_PORT" && ! ss -Hltn "sport = :$NEW_CON" | grep -q . && ! systemctl is-active --quiet mkmg-console-port.timer \
  && ok "nobody signed in: the console is back on $ORIG_CONSOLE_PORT" || bad "console did not return"
(cd /tmp && ask_port "$NEW_CON"); con_up "$NEW_CON"; wait_phase pending
CB_WAS=$CB; CB="https://127.0.0.1:$NEW_CON"; CJP=$(mktemp)
c_login "$CJP" claude-verify-admin "$CPW" >/dev/null; curl -sk -b "$CJP" -o /dev/null "$CB/dashboard"
wait_phase kept && con_up "$NEW_CON" && ! systemctl is-active --quiet mkmg-console-port.timer \
  && ok "an administrator opened it there: the port is confirmed" || bad "not confirmed: $(cat /etc/mkmg/net/console.json)"
CB=$CB_WAS; rm -f "$CJP"
out=$($MKMG console-port set "$ORIG_CONSOLE_PORT" 2>&1) && con_up "$ORIG_CONSOLE_PORT" && ok "console back on $ORIG_CONSOLE_PORT from the server itself" || bad "console-port set: $out"
[[ "$(firewall-cmd --list-ports 2>/dev/null | tr ' ' '\n' | sort)" == "$(tr ' ' '\n' <<<"$FW_BEFORE" | sort)" ]] && ok "firewall ports as before the run" || bad "firewall: $(firewall-cmd --list-ports)"

echo "== 150 recipients: exactly one copy each"
MANY="$NONCE-many"; PARTS="$NONCE-parts"
python3 -I - "$MANY@$DOMAIN" <<'PY'
import smtplib, sys
sender = sys.argv[1]
s = smtplib.SMTP("127.0.0.1", int(__import__("os").environ["PORT_OUT"]), timeout=60); s.ehlo("verify.example.org")
s.sendmail(sender, [f"claude-r{i}@example.org" for i in range(150)],
           f"From: <{sender}>\r\nTo: <list@example.org>\r\nSubject: {sender}\r\n\r\nbody\r\n".encode()); s.quit()
PY
D=$(date -R)
part() {  # one filter run for a part of the recipients of one queue file, as Postfix starts it after a split
  printf 'From: <%s>\nTo: <list@example.org>\nDate: %s\nMessage-ID: <%s>\nSubject: %s\n\nbody\n' \
    "$PARTS@$DOMAIN" "$D" "$PARTS@$DOMAIN" "$PARTS" \
    | runuser -u mkmg -- $MKMG filter --direction out --queue-id "CLAUDE$$" --client 127.0.0.1 \
        --sender="$PARTS@$DOMAIN" -- $(seq -f 'claude-r%g@example.org' "$1" "$2")
}
part 0 99 & p1=$!; part 100 149 & p2=$!; wait "$p1"; c1=$?; wait "$p2"; c2=$?
copies() {  # "addresses copies" of $1 in the sink
  grep -rlZ -- "$1" "$SINK" 2>/dev/null | xargs -0 -r cat | tr -d '\r' | python3 -I -c '
import re, sys
got = re.findall(r"^X-Rcpt-Args: *(?:TO:)?<?(claude-r\d+)@", sys.stdin.read(), re.M | re.I)
print(len(set(got)), len(got))'
}
for t in "$MANY" "$PARTS"; do
  for _ in $(seq 1 60); do n=$(copies "$t"); [[ "${n#* }" -ge 150 ]] && ! postqueue -j | grep -q -- "$t" && break; sleep 1; done
done
sleep 2
n=$(copies "$MANY"); [[ "$n" == "150 150" ]] && ok "over SMTP: 150 of 150 recipients, 150 copies" \
  || bad "over SMTP: recipients and copies $n, expected 150 150"
n=$(copies "$PARTS"); [[ "$n" == "150 150" && "$c1$c2" == "00" ]] && ok "two parts of one queue file at once: 150 of 150 recipients, 150 copies" \
  || bad "two parts at once: recipients and copies $n, expected 150 150 (codes $c1 $c2)"

echo "== stage 8: MIME limits, secrets, metrics, backup, SELinux"
S8="$NONCE-s8"
before=$(q_items attachment held)
python3 -I - "$S8@example.org" "$RCPT" "$S8-bomb" <<'PY'
import smtplib, sys
sender, rcpt, subj = sys.argv[1:4]
parts = "".join("--B\r\nContent-Type: text/plain\r\n\r\npart\r\n" for _ in range(600))
msg = (f"From: <{sender}>\r\nSubject: {subj}\r\nMIME-Version: 1.0\r\n"
       f"Content-Type: multipart/mixed; boundary=B\r\n\r\n{parts}--B--\r\n")
s = smtplib.SMTP("127.0.0.1", int(__import__("os").environ["PORT_IN"]), timeout=60); s.ehlo("verify.example.org"); s.sendmail(sender, [rcpt], msg.encode()); s.quit()
PY
for _ in $(seq 1 60); do [[ $(q_items attachment held) -gt $before ]] && break; sleep 1; done
[[ $(( $(q_items attachment held) - before )) -eq 1 ]] && ! grep -rlq -- "$S8-bomb" "$SINK" \
  && ok "MIME bomb (600 parts) held in quarantine, not delivered" || bad "MIME bomb: held $(( $(q_items attachment held) - before ))"
out=$($MKMG doctor 2>&1) && ok "secrets: $(tail -1 <<<"$out")" || bad "doctor: $out"
systemctl start mkmg-metrics.service && grep -q '^mkmg_postfix_queue_up 1$' /var/lib/mkmg/metrics/mkmg.prom \
  && ok "metrics written ($(grep -c '^mkmg_' /var/lib/mkmg/metrics/mkmg.prom) series, queue_up 1)" || bad "metrics file"
systemctl is-enabled --quiet mkmg-backup.timer && systemctl is-enabled --quiet mkmg-metrics.timer \
  && ok "backup and metrics timers enabled" || bad "timers not enabled"
BK=$(mktemp -d /root/claude-verify-backup.XXXXXX)
out=$($MKMG backup run --dir "$BK" --keep-days 1 2>&1) && b=$(ls "$BK"/mkmg-*.tgz | head -1) \
  && $MKMG backup check "$b" >/dev/null && [[ "$(stat -c %a "$BK")" == "700" && "$(stat -c %a "$b")" == "600" ]] \
  && ok "backup written and checked (700/600): $(cut -c1-90 <<<"$out")" || bad "backup: $out"
rm -rf "$BK"
# ADR-0027: mail to the administrator (the sink takes it)
systemctl is-enabled --quiet mkmg-report.timer && systemctl is-active --quiet mkmg-report.timer \
  && ok "mkmg-report.timer enabled and active" || bad "mkmg-report.timer not active"
rm -f /var/lib/mkmg/report-day
for kv in "notify.admin_address=$NONCE-adm@example.org" notify.report_hour=0 notify.daily_report=on notify.backup=error; do
  $MKMG settings set "${kv%%=*}" "${kv#*=}" --actor claude-verify >/dev/null
done
report_log() { journalctl -u mkmg-report.service -n 5 -o cat --no-pager | grep '^daily report' | tail -1; }
systemctl start mkmg-report.service; f=$(sink_file "$NONCE-adm@example.org"); body=$(tr -s ' ' < "${f:-/dev/null}")
grep -q '^Auto-Submitted: auto-generated' <<<"$body" && grep -qE '^ (Messages|Писем) [0-9]+' <<<"$body" \
  && grep -qE '^ (Disk|Диск) / [0-9]+%' <<<"$body" && ! grep -qE 'cannot be read|Not checked|не удалось прочитать|Не проверено' <<<"$body" \
  && ok "daily report in the sink: $(report_log)" || bad "daily report: file '$f', $(report_log)"
systemctl start mkmg-report.service; second=$(report_log); sleep 3
[[ "$second" == *"already sent today"* && $(grep -rl -- "$NONCE-adm@example.org" "$SINK" | wc -l) -eq 1 ]] \
  && ok "the report goes once a day" || bad "second start: $second"
$MKMG settings set notify.admin_address "$NONCE-bkp@example.org" --actor claude-verify >/dev/null
out=$($MKMG backup run --dir /proc/claude-verify-none --keep-days 1 2>&1); rc=$?
f=$(sink_file "$NONCE-bkp@example.org"); [[ $rc -eq 1 && -n "$f" ]] \
  && ok "a failed backup: exit 1 and a mail to the administrator" || bad "failed backup: exit $rc, mail '$f': $out"
labels=$(for d in quarantine metrics model tls requests; do stat -c %C "/var/lib/mkmg/$d" | cut -d: -f3; done | sort -u)
[[ "$labels" == "mkmg_var_lib_t" ]] && semodule -l | grep -qw mkmg \
  && ok "SELinux: module mkmg, quarantine/metrics/model/tls/requests labelled mkmg_var_lib_t" || bad "SELinux label or module: $labels"
avc=$(awk -v t="$START_EPOCH" -F'[(:.]' '/type=AVC/ && (/scontext=[^ ]*postfix_/ || /mkmg_var_lib_t/) { if ($2 + 0 >= t) n++ } END { print n + 0 }' /var/log/audit/audit.log)
[[ "$avc" == "0" ]] && ok "SELinux: 0 AVC from Postfix, the filter or on gateway data during this run" || bad "SELinux: $avc AVC (postfix_* / mkmg_var_lib_t)"
labels=$(stat -c %C /var/lib/postfix /var/lib/postfix/postscreen_cache.lmdb | cut -d: -f3 | sort -u)
[[ "$labels" == postfix_data_t ]] && ok "SELinux: Postfix data labelled postfix_data_t" || bad "SELinux: Postfix data: $labels"

echo "== cleanup"
held_of_run() { echo "select q.path from quarantine_items q join messages m using (gw_id) where m.env_from like :'nonce' and q.state = 'held' and q.path not like '%/claude-verify-none' order by 1;" \
  | runuser -u mkmg -- psql -qtA -d mkmg -v nonce="$NONCE%"; }
held_before=$(held_of_run)
cleanup && ok "stand restored" || bad "stand NOT restored (see above)"
left=$(echo "select count(*) from messages m where (env_from like :'nonce' or exists (select 1 from recipients r where r.gw_id = m.gw_id and r.address like :'nonce')) and not exists (select 1 from quarantine_items q where q.gw_id = m.gw_id);" \
  | runuser -u mkmg -- psql -qtA -d mkmg -v nonce="$NONCE%" 2>&1)
[[ "$left" == 0 ]] && ok "test rows removed" || bad "test rows left: $left"
kept=$(held_of_run)
gone=$(while read -r f; do [[ -z "$f" || -f "$f" ]] || echo "$f"; done <<<"$kept" | wc -l)
[[ ( -n "$kept" || -n "$ONLY" ) && "$kept" == "$held_before" && "$gone" == 0 ]] && ok "the quarantine is kept: $(grep -c . <<<"$kept") held messages of this run" || bad "quarantine: held before the cleanup $(grep -c . <<<"$held_before"), after $(grep -c . <<<"$kept"), files missing $gone"
[[ "$(setting ad.servers)" == "$ORIG_AD_SERVERS" ]] && ok "ad.servers as before" || bad "ad.servers changed"
echo "== libraries of the gateway: exactly the checked list"
LIB_DIFF=$(/opt/mkmg/current/venv/bin/python -I - <<'PY'
import importlib.metadata as md, importlib.resources as res, re
canon = lambda n: re.sub(r"[-_.]+", "-", n).lower()
from pip._vendor.packaging.markers import Marker
want = {canon(n): v for n, v, m in re.findall(r"^([\w.\-]+)(?:\[[\w,]+\])?==([^\s;]+)(?: *; *([^\\\n]+))?", (res.files("gw") / "locks/run.txt").read_text(), re.M) if not m or Marker(m.strip()).evaluate()}
have = {canon(d.name): d.version for d in md.distributions() if canon(d.name) not in ("mkmg", "pip")}
print(len(have), *(f"{n}:{have.get(n)}!={want.get(n)}" for n in sorted(have | want) if have.get(n) != want.get(n)))
PY
)
[[ "$LIB_DIFF" =~ ^[1-9][0-9]+$ ]] && ok "$LIB_DIFF libraries, all of the versions in the list" || bad "libraries differ from the list: $LIB_DIFF"

echo "== result: $PASS passed, $FAIL failed${ONLY:+ (only: $ONLY)}"
((FAIL == 0))

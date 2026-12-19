# SKELETON — карта MK MG

Структурная карта до широкого поиска. Код прав, скелет чинить. Обновлять перед push (чеклист в конце).

## Пакет `mkmg` (импорт `gw`, `src/gw/`)

| Файл | Роль |
| --- | --- |
| `__init__.py` | `__version__` из метаданных пакета |
| `config.py` | конфиг до старта из env (`/etc/mkmg/mkmg.env`): БД, веб host/port (только loopback до этапа 5), каталог данных |
| `gwid.py` | `new_gw_id()` / `is_gw_id()` — идентификатор письма `gw-…` (время + случайная часть) |
| `i18n.py` | каталог строк: английский = msgid, русский перевод; `tr(msgid, lang)`; `CODE_MSGIDS` — строки CLI |
| `db/engine.py` | engine (pool_pre_ping), сессии, `ping()`, `upgrade_to_head()` (Alembic) |
| `db/models.py` | таблицы: `messages` (+`queue_id`), `recipients`, `settings`, `audit`, `ad_addresses`, `ad_unknown`, `ad_sync_state`, `verdicts`; этапы 3–4 — `db/models_rules.py`: `object_groups`/`object_items`, `rules`, `rule_versions`, `rule_hits`, `quarantine_items`, `actions_log`, `ad_owners`, `ad_group_members` |
| `migrations/` | Alembic: `0001_initial`, `0002_queue_id`, `0003_ad_list`, `0004_verdicts`, `0005_rules_quarantine` |
| `settings/registry.py` | реестр настроек `SettingDef` (подпись/пояснение msgid, тип, единицы, мин/макс, выбор, дефолт) |
| `settings/service.py` | `SettingsService.get/set/all/is_default/stored_invalid`; set → проверка диапазона и порядка (`ORDERED_GROUPS`: пороги спама low ≤ mid ≤ high) + аудит |
| `web/app.py` | FastAPI: `GET /health` → 200 / 503 (БД); страницы карантина по подписанной ссылке |
| `web/quarantine.py` | `GET/POST /quarantine/{token}`: показ одного письма, выпуск/удаление только POST; вирус — отказ |
| `cli.py` | `mkmg db upgrade`, `settings list/get/set`, `health`, `web`; под root команды БД перезапускаются от `mkmg` (peer) |
| `cli_mail.py` | `mkmg filter` (из Postfix pipe), `policy`, `postfix render/apply`, `trace GW_ID` (с вердиктами), `ad sync/status`, `checks render/apply` |
| `mail/filter.py` | фильтр после очереди: gw_id, запись в БД, проверки (этап 2), правила (`dispatch`); ошибка, недоступная проверка или сломанное правило → 75 |
| `mail/dispatch.py` | этапы 3–4: решение по получателю, карантин → доставки по группам изменений → блокировки (NDR по настройке); готовые получатели не повторяются при ретрае; без правил — поведение этапа 2 |
| `rules/facts.py`, `rules/objects.py`, `rules/engine.py` | факты письма (вердикты, заголовки, вложения), объекты кто/что/когда, движок (приоритет, ИЛИ внутри поля, И между полями, финальное действие) |
| `rules/modify.py` | правки письма: заголовок, снятие вложений (уведомление вместо части) |
| `rules/store.py`, `rules/starter.yaml` | загрузка набора, справочник AD (владелец адреса, группы с вложенностью), импорт/экспорт YAML с версиями и аудитом; стартовый набор §5.4 |
| `quarantine/store.py` | файлы AES-256-GCM (`/etc/mkmg/mail.key`), элементы по получателю, выпуск/удаление/истечение, `actions_log` |
| `quarantine/report.py` | ежедневная сводка спам-карантина, подписанные ссылки (HMAC, срок = срок элемента) |
| `cli_rules.py` | `mkmg rules import/export/list/test` (`--at` — время приёма для «когда»), `mkmg quarantine list/show/release/delete/daily` |
| `settings/rule_defs.py` | настройки правил и карантина: `rules.ndr_on_block`, `rules.dangerous_extensions`, `rules.timezone`, `quarantine.*`, `notify.language` |
| `mail/policy.py` | policy-служба 127.0.0.1:10040: 550/450 по списку из БД, 450 при лежащей БД; цикл выкачки списка AD |
| `mail/ad.py` | выкачка адресов из AD (ldap3, paged) с владельцем и группами (вложенность раскрыта), защита от пустой/урезанной выкачки, `ad_unknown` |
| `mail/checks.py` | этап 2: запуск проверок (спам — в обе стороны), `hold_reason` (только без правил), заголовки `X-MKMG-*`, запись `verdicts` |
| `mail/scanners.py` | клиенты clamd (INSTREAM) и spamd (SYMBOLS), MIME, DKIM из тестов SA, SPF из `Received-SPF` |
| `mail/spf.py` | SPF на RCPT (pyspf через свой резолвер), один раз на транзакцию |
| `mail/services_conf.py` | `mkmg checks apply`: SpamAssassin `mkmg.cf`, freshclam, Unbound (`dns.mode`) |
| `settings/check_defs.py` | настройки проверок: антивирус, спам, SPF, `dns.mode`, `av.update_mirror` |
| `mail/postfix.py` | генерация main.cf/master.cf/header_checks из настроек; apply с бэкапом и `postfix check` |
| `settings/mail_defs.py`, `settings/validators.py` | настройки пути письма (1b) и проверки строк (домены, сети, next hop, DNSBL, DN, фильтр) |

## Настройки (реестр)

Почта (1b): `mail.hostname`, `mail.relay_domains`, `mail.trusted_networks` (127.0.0.0/8), `mail.inbound_next_hop`/`outbound_next_hop` (пусто = очередь), `mail.message_size_limit_mb` 50, `smtp.conn_count_limit` 50 / `conn_rate_limit` 60 / `message_rate_limit` 0, `dnsbl.sites` (пусто) / `dnsbl.threshold` 1, `ad.recipient_check` on, `ad.servers`, `ad.security` ldaps, `ad.base_dn`, `ad.bind_user`, `ad.sync_filter`, `ad.timeout_seconds` 30, `ad.sync_interval_minutes` 15, `ad.max_list_age_hours` 24, `ad.sync_max_drop_percent` 50. Как в прежнем шлюзе: `smtp.banner`, `smtp.helo_checks`, `smtp.reject_unknown_client`, `smtp.reject_unknown_sender_domain`, `smtp.smtputf8`, `smtp.max_processes_in/out`, `tls.received_header`, `tls.log`, `queue.delay_warning_hours` 4, `queue.lifetime_days` 5, `dnsbl.skip_networks`.

Проверки (2): `checks.antivirus` on, `checks.spam` on, `spam.max_size_kb` 1024, `spf.check` on, `spf.fail_action` reject/tag, `dns.mode` recursive/forward, `av.update_mirror` (зеркало Microsoft). MIME: структурные дефекты и два `Content-Type`/`Content-Transfer-Encoding` в одной части → `broken` (hold), все прочие дефекты (base64 без `=`, нет закрывающей границы, неизвестная кодировка и т.п.) → `defects` (доставляется). Антивирус: сверх лимитов clamd (`AlertExceedsMax`) → `partial`, доставляется, решают правила.

Правила и карантин (3–4): `rules.ndr_on_block` off, `rules.dangerous_extensions`, `rules.timezone` Europe/Moscow, `quarantine.virus_retention_days` 7, `quarantine.daily_report` on, `quarantine.public_url` (пусто), `quarantine.report_from`, `notify.language` en.

Прочие: `check.timeout_seconds` 60 с · `quarantine.retention_days` 7 дн (спам и вложения) · `spam.threshold_low/mid/high` 3/5/10 · `ui.default_language` en (en/ru).

## Эндпоинты

| Где | Что |
| --- | --- |
| `127.0.0.1:8600` `GET /health` | `{status, version, component: web, db}`; 503 при недоступной БД |
| `:25` | вход: postscreen → smtpd → очередь → `mkmg-in` |
| `:26` | выход (только `mail.trusted_networks`) → очередь → `mkmg-out` |
| `127.0.0.1:10040` | `mkmg-policy` (протокол policy Postfix) |
| `127.0.0.1:5353` | `mkmg-unbound` — резолвер проверок |
| `127.0.0.1:3310` / `:783` | `mkmg-clamd` / `spamassassin` |
| `127.0.0.1:8600` `GET/POST /quarantine/{token}` | страница письма из сводки (публикация наружу — через обратный прокси, этап 5) |
| `127.0.0.1:2526` | только стенд: `mkmg-test-sink` (smtp-sink → `/var/lib/mkmg-sink`) |

## Развёртывание

| Путь | Что |
| --- | --- |
| `scripts/install.sh --wheel …` | пакеты (только недостающие), PostgreSQL, пользователь `mkmg`, роль/БД, env, релиз на каждый wheel `releases/<версия>-<sha12>` (venv на месте, маркер sha256 последним), `db upgrade`, юнит (рядом или `../deploy/systemd`), health, откат симлинка на прошлую версию с проверкой health |
| `scripts/uninstall.sh [--purge]` | снять своё; `--purge` — БД, данные, конфиг, пользователь |
| `deploy/systemd/mkmg-web.service`, `mkmg-policy.service`, `mkmg-test-sink.service` | юниты: веб, policy+выкачка AD, тестовый приёмник (только `--test-sink`) |
| `scripts/verify.sh --rcpt ящик@домен` | стендовый гейт (только лаборатория с sink): 73 проверки (PASS) с этапов 3–4, при любом выходе — восстановление стенда (trap EXIT), синтетика `claude-verify-` убирается |
| `/etc/mkmg/ad.secret`, `/etc/mkmg/tls/` | пароль учётки AD (root:mkmg 640); самоподписанный сертификат SMTP |
| `/etc/mkmg/mail.key`, `/var/lib/mkmg/quarantine/` | ключ карантина (root:mkmg 640, создаётся один раз, бэкапить вместе с данными); зашифрованные письма |
| `mkmg-quarantine.timer` | 07:00 ежедневно: истечение срока и сводки |
| `/opt/mkmg/releases/<версия>-<sha12>/venv`, `/opt/mkmg/current` | код (хранятся текущий, предыдущий и 2 новейших) |
| `/etc/mkmg/mkmg.env`, `/var/lib/mkmg` | конфиг до старта, данные |

## Инструменты

`tools/verify.ps1` (ruff + pytest; стендовый `scripts/verify.sh` — с 1b, `.venv` на Python 3.12 через uv) · `tools/package.ps1` (wheel + скрипты в `dist/`) · `tools/deploy-stand.ps1` (выкладка на `ssh stand` + проверка соседей) · `tools/graphify.ps1`.

## ADR

`docs/adr/README.md` — 0001…0012.

## Чеклист обновления перед push

Новый модуль/путь · таблица или миграция · эндпоинт · настройка в реестре · скрипт · ADR → строка здесь.
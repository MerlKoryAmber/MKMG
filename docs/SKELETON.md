# SKELETON — карта MK MG

Структурная карта до широкого поиска. Код прав, скелет чинить. Обновлять перед push (чеклист в конце).

## Пакет `mkmg` (импорт `gw`, `src/gw/`)

| Файл | Роль |
| --- | --- |
| `__init__.py` | `__version__` из метаданных пакета |
| `config.py` | конфиг до старта из env (`/etc/mkmg/mkmg.env`): БД, веб host/port (loopback), консоль host/port (0.0.0.0:8006, `MKMG_CONSOLE_*`), каталог данных |
| `gwid.py` | `new_gw_id()` / `is_gw_id()` — идентификатор письма `gw-…` (время + случайная часть) |
| `i18n.py` | английский = msgid, русский — `web/i18n/ru/LC_MESSAGES/messages.po` (Babel, без компиляции); `tr(msgid, lang)`, `Translations` для Jinja; `CODE_MSGIDS` — строки CLI |
| `db/engine.py` | engine (pool_pre_ping), сессии, `ping()`, `upgrade_to_head()` (Alembic) |
| `db/models.py` | таблицы: `messages` (+`queue_id`), `recipients`, `settings`, `audit`, `ad_addresses`, `ad_unknown`, `ad_sync_state`, `verdicts`; этапы 3–4 — `db/models_rules.py`: `object_groups`/`object_items`, `rules`, `rule_versions`, `rule_hits`, `quarantine_items`, `actions_log`, `ad_owners`, `ad_group_members`; этап 5 — `db/models_console.py`: `console_users`, `web_sessions`, `user_lists`; `models_model.py` — `labels` (этап 7); `models_rejects.py` — `rejects`, `journal_cursors` (ADR-0020)` |
| `migrations/` | Alembic: `0001_initial`, `0002_queue_id`, `0003_ad_list`, `0004_verdicts`, `0005_rules_quarantine`, `0006_console`, `0007_labels`, `0008_action_objects` (данные: действия правил → имена, ADR-0019), `0009_rejects` (ADR-0020), …, `0012_quarantine_seen` (ADR-0036), `0013_events_out` (ADR-0039), `0014_quarantine_owner_seen` (ADR-0040) |
| `settings/registry.py` | реестр настроек `SettingDef` (подпись/пояснение msgid, тип, единицы, мин/макс, выбор, дефолт) |
| `settings/service.py` | `SettingsService.get/set/all/is_default/stored_invalid`; set → проверка диапазона и порядка (`ORDERED_GROUPS`: пороги спама low ≤ mid ≤ high) + аудит |
| `web/app.py` | FastAPI: `GET /health` → 200 / 503 (БД); страницы карантина по подписанной ссылке; `console=True` — консоль (роутеры, CSP и заголовки безопасности) |
| `web/nav.py` | дерево меню (ADR-0013): Dashboard, Mail Filter (+ объекты), Configuration, Administration, Statistics; видимость по правам |
| `web/auth.py` | роли прежнего шлюза (admin, qmanager, audit, helpdesk) и права; scrypt, блокировка после неудач, сессии (SHA-256 токена, простой), портал по AD bind |
| `web/core.py` | Jinja + gettext, `need(perm)`, CSRF в `form()`, flash, время в `rules.timezone` |
| `web/pages_*.py` | страницы: session (вход/выход/язык), filter (список правил слева, правило справа — блоки From/To/What/When/Action, ADR-0019; импорт/экспорт), actions (объекты действий: встроенные финальные и свои), objects (кто/что/когда), config (вкладки настроек), users (учётки, LDAP, сертификаты), admin (сводка, службы, журнал, трекинг, очереди, аудит), quarantine (3 карантина, личные списки), portal (владелец ящика), stats |
| `locks/run.txt`, `locks/build.txt` | точные версии и контрольные суммы библиотек; создаёт `tools/lock.ps1`, ставит `scripts/install.sh` при первой установке; обновление берёт самые новые (ADR-0049) |
| `web/starter_texts.py` | описания стартовых групп объектов: перевод при показе |
| `web/setting_forms.py`, `templates/settings_macros.html` | настройки: таблица параметров + окно правки одного значения; таблицы списков «Создать / Изменить / Убрать» с комментариями; список по одному в строке; узел + порт + Use MX; узлы доставки для правил |
| `web/labels.py` | подписи вместо кодов: действия аудита, задачи root, очереди, ошибки форм (msgid `ui` у SettingError/AuthError) |
| `web/stats.py`, `web/system.py` | статистика из БД; systemctl / journalctl / `postqueue -j` (только чтение) |
| `web/templates/`, `web/static/` | шаблоны Jinja; `style.css` (вид по ui-kit, ADR-0050: токены `--k-*` из тем, дерево меню), `mailbox.css` (карантин), `app.js` (модальное подтверждение, без `confirm()`), шрифт Inter (OFL) |
| `rootreq.py` | запросы консоли к root: файл `requests/*.json` → `mkmg-root.path` → `mkmg root run-requests`; строгая проверка, фиксированные argv; `SafeDir` — файлы в каталогах `mkmg` только через дескриптор каталога (openat, O_NOFOLLOW) |
| `consoleport.py` | порт консоли (ADR-0032): смена через root, подтверждение входом, возврат (таймер, загрузка); состояние — `/etc/mkmg/net/console.json`; `mkmg console-port show/set/settle` |
| `netconf.py`, `netapply.py`, `cli_net.py` | сеть сервера (ADR-0029): проверка полей и чтение nmcli; применение с контрольной точкой, возврат (таймер, загрузка); `mkmg net show/revert/settle/recover`, `mkmg audit-add`. Состояние — `/etc/mkmg/net/` (`pending.json` — ждёт «Оставить», `state.json` — для консоли) |
| `web/pages_network.py` | Configuration → Network/Time: черновик `net-draft.json`, полоса «Оставить / Вернуть сейчас» на всех страницах; заявки в `requests-net/` |
| `terminal.py`, `web/pages_terminal.py`, `web/static/xterm/` | консоль сервера (ADR-0030): root-сторона (`/bin/login` в псевдотерминале на локальном сокете), WebSocket с билетом и проверкой Origin; xterm.js (байт в байт, MIT) |
| `cli_console.py` | `mkmg users list/add/passwd/set/delete`, `mkmg console` (HTTPS), `mkmg root run-requests` |
| `rules/edit.py`, `rules/userlists.py` | правка правил и групп из веба (версии, аудит, переименование переносится в правила), правило со страницы целиком `draft`/`widening`/`save_draft` (ADR-0028), порядок правил `ordered`/`reorder` (порядок консоли → приоритеты, аудит `rule.order`); личные списки welcome −100 / block +100 (только входящие, только этот получатель) |
| `backup.py`, `backup_db.py`, `backup_root.py` | копии правил, настроек и ключей (ADR-0038): формат, шифрование и папка; база (`restore`, `write=False` — проба); сторона root: создание, восстановление, файлы для консоли |
| `web/pages_backup.py`, `templates/backup*.html` | Конфигурация → Резервные копии |
| `events.py`, `db/models_events.py` | события для syslog (ADR-0039): очередь `events_out` пишется той же транзакцией (слушатели на `audit`, `actions_log`, `rejects`; письмо — `message_done` из `filter.set_outcome`), `describe` — что в событии |
| `syslog_out.py`, `cli_events.py` | отправка: RFC 5424, JSON/CEF, UDP/TCP/TLS, журнал Postfix по своему курсору; `mkmg events run` (служба `mkmg-syslog`); состояние — `syslog-state.json` в каталоге данных |
| `web/pages_syslog.py`, `templates/syslog.html` | Конфигурация → Syslog/SIEM: настройки, состояние, проверочное событие |
| `metrics.py` | метрики очереди и исходов в формате Prometheus |
| `doctor.py` | проверка владельцев и прав секретов |
| `admin_mail.py`, `cli_report.py` | письма администратору (ADR-0027): `mkmg report daily [--show]`, `mkmg report backup --result ok/error`; отметки `report-day`, `last-backup.json` в каталоге данных |
| `cli_ops.py` | `mkmg backup run/check/index/restore/db`, `mkmg metrics`, `mkmg doctor`, `mkmg rejects collect` (ADR-0020) |
| `model/labels.py` | метки из действий людей над спам-карантином (ADR-0015) |
| `model/features.py` | признаки из вердиктов, без текста письма |
| `model/logistic.py` | логистическая регрессия на чистом Python, отчёт на отложенной выборке по времени |
| `model/shadow.py` | вердикт модели в фильтре: только запись, ошибка → `model: error` |
| `cli_model.py` | `mkmg labels collect/stats`, `mkmg model train/show/candidate/apply/revert` (train пишет кандидата), `mkmg learn` (pipe порта обучения) |
| `mail/kam.py`, `mail/sa_rules.py`, `mail/sa_dump.pl` | KAM (ADR-0022): второй запрос к SpamAssassin и разница баллов; хранилище наборов правил — обновление, проба, `keep`/`pending`, `recover`, откат, список правил `index.json`; `kam_channel.asc` — открытый ключ канала |
| `cli_spamrules.py` | `mkmg spamrules update / rollback / recover / status` (root), `apply_checks` для `checks apply`, `_follow` — служба по подписи файлов, общая блокировка `lock` |
| `settings/kam_defs.py`, `web/pages_kam.py` | `kam.mode`, `kam.timeout_seconds`, `kam.scores`, `spamrules.auto_update`; вкладки «KAM» (версии, сравнение) и «Баллы KAM» |
| `mail/archive.py`, `mail/archive_worker.py` | архивы (ADR-0023): вердикт `archive`, поправка вердикта антивируса; отдельный процесс с libarchive через `ctypes`, пределы, файлы из архива — в clamd |
| `mail/office_macros.py` | макросы Office (ADR-0033): OLE, XML, MHTML; работает в процессе разборщика отдельным запуском, в фильтре — только `wanted` |
| `mail/safe_mime.py` | разбор письма, который не падает ни на каком заголовке: `parse`, `filename`, `unreadable`; им пользуются фильтр, правила, карантин |
| `mail/watchdog.py` | сторож фильтра: SIGALRM → `FilterTimeout` (75); `critical()` откладывает сигнал до записи сдачи письма, уведомления, NDR |
| `mail/dkim_sign.py` | DKIM-подпись исходящих (dkimpy), ключ `/etc/mkmg/dkim/<селектор>.key`, `generate`, `imported` (ключ другого шлюза), `present`, `dns_record` |
| `mail/side.py` | действия notify / bcc: один раз на письмо (отметка в `actions_log`) |
| `settings/outbound_defs.py` | `dkim.*`, `notify.admin_address`, `mail.transports`, `out.rate_limit_per_domain` |
| `quarantine/show.py` | HTML письма для рамки: разрешённые теги, картинки, исходный текст (ADR-0036) |
| `web/mailbox.py`, `templates/quarantine*.html`, `templates/mailbox_macros.html`, `static/mailbox.*` | карантин как почта: список, письмо, действия; общий для портала (`/portal/q`) и консоли, различия — `Box` |
| `templates/rules.html`, `templates/rule_detail.html` | почтовый фильтр: список и бокс правила поверх него (`?part=1` — только бокс, ADR-0051) |
| `quarantine/preview.py`, `quarantine/preview_worker.py` | просмотр вложений (ADR-0037): вид файла по содержимому, очередь, проверка ответа службы; разборщик — отдельный процесс без доступа к шлюзу |
| `quarantine/view.py` | безопасный показ письма: заголовки, текст (HTML → текст), список вложений |
| `settings/console_defs.py` | `web.session_idle_minutes` 60, `web.login_max_failures` 5, `web.lockout_minutes` 15, `web.password_min_length` 12, `web.portal` |
| `web/api.py`, `apikeys.py` | API карантина `/api/v1/quarantine` (ADR-0042): ключ `Bearer`, чьи письма видны, ошибки в JSON; создание, проверка, отзыв ключей, предел запросов |
| `web/pages_api.py`, `templates/api_keys.html` | Конфигурация → «Ключи API», только администратор |
| `web/quarantine.py` | `GET/POST /quarantine/{token}?do=…`: одно письмо, доставить / удалить / белый / чёрный список только POST; вирус — отказ |
| `web/pages_link.py`, `templates/link_open.html` | вход в портал по ссылке `/quarantine/open/{token}` (один адрес, `Principal.by_link`); «Прислать ссылку» `/portal/link` |
| `web/pages_letters.py`, `templates/letters.html` | Детектор спама → Письма: правка, просмотр в рамке без скриптов, пробное письмо; отзыв всех ссылок |
| `cli.py` | `mkmg db upgrade`, `settings list/get/set`, `health`, `web`; под root команды БД перезапускаются от `mkmg` (peer) |
| `cli_mail.py` | `mkmg filter` (из Postfix pipe), `policy`, `postfix render/apply`, `trace GW_ID` (с вердиктами), `ad sync/status`, `checks render/apply` |
| `mail/filter.py` | фильтр после очереди: gw_id, запись в БД (`record`: повтор = тот же `queue_id`, отправитель, размер и набор получателей), проверки (этап 2), правила (`dispatch`); ошибка, недоступная проверка или сломанное правило → 75 |
| `mail/dispatch.py` | этапы 3–4, 6: побочные действия notify/bcc (шаг 0, один раз), решение по получателю, карантин → доставки по группам изменений → блокировки (block — NDR по настройке, bounce — всегда, drop — никогда); другой получатель (redirect) и узел доставки (route → X-MKMG-Route, ADR-0017); готовые получатели не повторяются при ретрае; без правил — поведение этапа 2; исходящие подписываются DKIM перед следующим узлом |
| `rules/facts.py`, `rules/objects.py`, `rules/engine.py` | факты письма (вердикты, заголовки, вложения), объекты кто/что/когда, движок (приоритет, ИЛИ внутри поля, И между полями, финальное действие; баллы `add_points` — ADR-0041) |
| `mail/dnsbl.py` | DNSBL в фильтре (ADR-0020): разбор `dnsbl.sites`, параллельный опрос через Unbound, вердикт `dnsbl` |
| `mail/rejects.py` | отказы при приёме из журнала Postfix (`NOQUEUE: reject`) → `rejects`, курсор, срок хранения |
| `mail/subject.py` | тема письма: чтение, запись при приёме, стирание по сроку (ADR-0025) |
| `mail/retention.py` | срок хранения записей о письмах и действий: подсчёт и удаление порциями (ADR-0026) |
| `web/tracking_rejects.py` | строки отказов в Центре отслеживания рядом с принятыми письмами; отбор по адресу и IP |
| `web/reject_stats.py` | причина отказа (одно правило в SQL для сводки и фильтра), сводка и дни (ADR-0024) |
| `mail/dmarc.py` | DMARC по RFC 9989 (ADR-0021): запись, обход дерева DNS, выравнивание, вердикт |
| `mail/dkim_check.py` | подписи домена автора (dkimpy) с пределами на ключ, размер и число |
| `mail/txt_dns.py` | TXT-запросы одного письма через Unbound, общий лимит времени |
| `mail/from_domain.py` | домен автора из `From` (один адрес или причина отказа) |
| `mail/dnsbl_catalog.py` | каталог открытых блок-листов DNS (зона, коды, вес, примечание) для вкладки DNSBL |
| `rules/actions.py` | объекты действий (ADR-0019): встроенные финальные `BUILTIN`, `to_objects` (старые описания → имена, для миграции 0008 и импорта YAML), `resolve` (имена → описания для движка) |
| `transfer/backup.py`, `transfer/rules.py`, `transfer/config.py`, `transfer/plan.py` | импорт из прежнего шлюза (ADR-0034): чтение файла без SQL и диска, перевод правил и настроек с замечаниями, просмотр `preview` и запись `apply` одной транзакцией (`write=False` — проба) |
| `web/pages_guide.py`, `templates/guide.html` | инструкция из `docs/guide` в консоли, только администратору; в пакете лежит как `gw/web/guide` |
| `web/pages_transfer.py`, `templates/transfer.html` | Конфигурация → вкладка «Импорт с другого шлюза»: загрузка, галки, своя копия (задача `backup`), ключ DKIM (задача `dkim-import`), запись |
| `rules/modify.py` | правки письма: заголовок (поставить / удалить), метка темы, снятие вложений (уведомление вместо части), дисклеймер |
| `rules/store.py`, `rules/starter.yaml` | загрузка набора, справочник AD (владелец адреса, группы с вложенностью), импорт/экспорт YAML с версиями и аудитом; стартовый набор §5.4 |
| `quarantine/store.py` | файлы AES-256-GCM (`/etc/mkmg/mail.key`), элементы по получателю, выпуск/удаление/истечение, `actions_log` |
| `quarantine/report.py` | сводка карантина (спам и вложения), письмо со ссылкой |
| `quarantine/schedule.py` | пора ли слать сводки: дни, времена, отметка последнего (ADR-0040) |
| `quarantine/links.py` | подписи ссылок на письмо и на ящик (HMAC, срок), серия `quarantine.link_series` и отзыв |
| `quarantine/letters.py`, `settings/letter_defs.py` | шаблоны писем: Jinja в песочнице, проверка на примерах, HTML → текст; исходные тексты |
| `cli_rules.py` | `mkmg rules import/export/list/test` (`--at` — время приёма для «когда»), `mkmg quarantine list/show/release/delete/daily/report` |
| `settings/rule_defs.py` | настройки правил и карантина: `rules.ndr_on_block`, `rules.dangerous_extensions`, `rules.timezone`, `quarantine.*`, `notify.language` |
| `mail/policy.py` | policy-служба 127.0.0.1:10040: 550/450 по списку из БД, 450 при лежащей БД; цикл выкачки списка AD |
| `mail/sender_limit.py`, `db/models_senders.py`, `templates/sender_blocks.html` | лимит на отправителя (ADR-0046): счётчик в памяти службы политики, таблица `sender_blocks` (миграция 0019), «Разблокировать»; письма — `mkmg report senders`, таймер `mkmg-senders` |
| `settings/access_defs.py` | `tls.domains`, `smtp.skip_senders`, `out.sender_limit*`, `mfa.*` (ADR-0044 – 0047) |
| `mfa.py`, `web/pages_second.py`, `templates/second.html`, `templates/users_mfa.html` | второй фактор через MK 2FA (ADR-0047): клиент API, попытки в памяти, `/login/second`; секрет `/etc/mkmg/mfa.secret`; миграция 0020 |
| `mail/ad.py` | выкачка адресов из AD (ldap3, paged) с владельцем и группами (вложенность раскрыта), защита от пустой/урезанной выкачки, `ad_unknown` |
| `mail/checks.py` | этап 2: запуск проверок (спам — в обе стороны), `hold_reason` (только без правил), заголовки `X-MKMG-*`, запись `verdicts` |
| `mail/scanners.py` | клиенты clamd (INSTREAM) и spamd (SYMBOLS), MIME, DKIM из тестов SA, SPF из `Received-SPF` |
| `mail/spf.py` | SPF на RCPT (pyspf через свой резолвер), один раз на транзакцию |
| `mail/services_conf.py` | `mkmg checks apply`: SpamAssassin `mkmg.cf` (+ свои баллы `spam.custom_scores`; не прошёл `--lint` — прежний файл), freshclam, Unbound (`dns.mode`) |
| `model/manage.py` | модель из веба (ADR-0018): кандидат, применить, вернуть, расписание и автоприменение, состояние |
| `model/learn.py` | порты обучения: образец (или вложенное `message/rfc822` / вложение `*.eml`) → метка `spam` (источник `port`) или `ham` (`hamport`), без текста |
| `model/senders.py` | список отправителей (ADR-0031): метки `ham` источника `senders` из записей о письмах, вызывается из `labels.collect` |
| `mail/firewall.py` | порты в firewalld: только `--add-port/--remove-port`; почта и консоль — `/etc/mkmg/firewall-ports`, обучение — `/etc/mkmg/firewall-learn-port` |
| `mail/selinux_ports.py` | тип `smtp_port_t` нашим нестандартным портам почты, учёт в `/etc/mkmg/selinux-ports` |
| `web/pages_model.py` | Детектор спама → Модель: кнопки (задачи root `model-*`), сверка модели и SpamAssassin, удаление меток |
| `settings/check_defs.py` | настройки проверок: антивирус, спам, SPF, `dns.mode`, `av.update_mirror`, свои баллы SpamAssassin `spam.custom_scores` (+ `.comments`) |
| `mail/postfix.py` | генерация main.cf/master.cf/header_checks из настроек; apply с бэкапом и `postfix check` |
| `settings/mail_defs.py`, `settings/validators.py` | настройки пути письма (1b) и проверки строк (домены, сети, next hop, DNSBL, DN, фильтр) |

## Настройки (реестр)

Почта (1b): `mail.hostname`, `mail.relay_domains`, `mail.trusted_networks` (127.0.0.0/8), `mail.inbound_next_hop`/`outbound_next_hop` (пусто = очередь), `mail.message_size_limit_mb` 50, `smtp.conn_count_limit` 50 / `conn_rate_limit` 60 / `message_rate_limit` 0, `dnsbl.sites` (пусто) / `dnsbl.threshold` 1 / `dnsbl.mark_threshold` 0 / `dnsbl.timeout_seconds` 10 (ADR-0020), `tracking.reject_days` 30, `ad.servers`, `ad.security` ldaps, `ad.base_dn`, `ad.bind_user`, `ad.sync_filter`, `ad.timeout_seconds` 30, `ad.sync_interval_minutes` 15, `ad.max_list_age_hours` 24, `ad.sync_max_drop_percent` 50. Как в прежнем шлюзе: `smtp.banner`, `smtp.helo_checks`, `smtp.reject_unknown_client`, `smtp.reject_unknown_sender_domain`, `smtp.smtputf8`, `smtp.max_processes_in/out`, `tls.received_header`, `tls.log`, `queue.delay_warning_hours` 4, `queue.lifetime_days` 5, `dnsbl.skip_networks`.

Проверки (2): `checks.antivirus` on, `checks.spam` on, `spam.max_size_kb` 1024, `spf.check` on, `spf.fail_action` reject/tag, `dmarc.check` on / `dmarc.timeout_seconds` 10 (ADR-0021), `dns.mode` recursive/forward, `av.update_mirror` (зеркало Microsoft), `spam.custom_scores` (`ПРАВИЛО=балл`, −100…100, консоль → Детектор спама → Свои баллы). MIME: структурные дефекты и два `Content-Type`/`Content-Transfer-Encoding` в одной части → `broken` (hold), все прочие дефекты (base64 без `=`, нет закрывающей границы, неизвестная кодировка и т.п.) → `defects` (доставляется). Антивирус: сверх лимитов clamd (`AlertExceedsMax`) → `partial`, доставляется, решают правила.

Правила и карантин (3–4): `rules.ndr_on_block` off, `rules.dangerous_extensions`, `rules.timezone` Europe/Moscow, `quarantine.virus_retention_days` 7, `quarantine.daily_report` on, `quarantine.report_days` (все дни), `quarantine.report_times` 07:00, `quarantine.report_content` new, `quarantine.public_url` (пусто), `quarantine.report_from`, `notify.language` en.

Укрепление (8): `mime.max_parts` 500, `mime.max_depth` 20, `filter.time_limit_seconds` 300, `filter.processes` 4, `backup.dir` /var/backups/mkmg, `backup.keep_days` 14, `backup.schedule` on, `backup.hour` 3, `queue.alert_deferred` 100.

Syslog/SIEM (ADR-0039): `syslog.enabled` off, `host`, `port` 514, `protocol` tcp, `format` json, `framing` newline, `facility` local0, `tls_ca`, `tls_name`, `send_messages/rejects/quarantine/logins/admin` on, `send_postfix` off, `subject` off, `max_pending` 200000.

Модель (7, ADR-0018): `model.shadow` off, `model.influence` off, `model.train_schedule` off/daily, `model.min_labels` 50, `model.auto_apply` off, `model.auto_apply_max_fp_percent` 1, `model.path` /var/lib/mkmg/model/model.json (рядом candidate/model.prev/last_train). Обучение: `learn.enabled` off, `learn.port` 2525, `learn.ham_enabled` off, `learn.ham_port` 2527, `learn.networks` (+ `.comments`), `learn.senders` (+ `.comments`), `learn.senders_per_day` 20.

Исходящие (6): `dkim.sign` off, `dkim.selector` mkmg, `dkim.sign_all` on, `dkim.domains`, `dkim.key_bits` 2048, `notify.admin_address`, `mail.transports` (домен=[хост]:порт), `out.rate_limit_per_domain` 0.

Консоль (5): `web.session_idle_minutes` 60, `web.login_max_failures` 5, `web.lockout_minutes` 15, `web.password_min_length` 12, `web.portal` on.

Прочие: `check.timeout_seconds` 60 с · `quarantine.retention_days` 7 дн (спам и вложения) · `spam.threshold_low/mid/high` 3/5/10 · `ui.default_language` en (en/ru).

## Эндпоинты

| Где | Что |
| --- | --- |
| `127.0.0.1:8600` `GET /health` | `{status, version, component: web, db}`; 503 при недоступной БД |
| `mail.port_in` (25) | вход: postscreen → smtpd → очередь → `mkmg-in` |
| `mail.port_out` (26) | выход (только `mail.trusted_networks`) → очередь → `mkmg-out` |
| `127.0.0.1:10040` | `mkmg-policy` (протокол policy Postfix) |
| `127.0.0.1:5353` | `mkmg-unbound` — резолвер проверок |
| `127.0.0.1:3310` / `:783` | `mkmg-clamd` / `spamassassin` |
| `127.0.0.1:8600` `GET/POST /quarantine/{token}` | страница письма из сводки (публикация наружу — через обратный прокси, этап 5) |
| `MKMG_CONSOLE_PORT` (8006) HTTPS | `mkmg-console`: консоль (`/login`, `/dashboard`, …; в режиме лабы `GET /login` сразу открывает консоль под admin, `?out=1` — кнопки «Войти как …», `POST /login/dev` — вход без пароля, выкл. → 404; `/tracking/<id>/log` — журнал письма, раскрывается под его строкой) и портал владельца ящика (`/portal`) |
| `learn.port` (2525, выкл.), `learn.ham_port` (2527, выкл.) | порты обучения (ADR-0018, ADR-0031): только `learn.networks`, образцы → метки `spam` / `ham`, не доставляют |
| `127.0.0.1:2526` | только стенд: `mkmg-test-sink` (smtp-sink → `/var/lib/mkmg-sink`) |

## Развёртывание

| Путь | Что |
| --- | --- |
| `install.sh`, `scripts/install.sh`, `scripts/install-menu.sh` | одна команда без параметров: скачивает репозиторий, если запущена по ссылке, собирает пакет, вопросы и меню; `--unattended` и остальные ключи — для скриптов; `--dev-passwordless on|off` — вход в консоль без пароля (только лаба, флаг в env); пакеты (только недостающие), PostgreSQL, пользователь `mkmg`, роль/БД, env, релиз на каждый wheel `releases/<версия>-<sha12>` (venv на месте, маркер sha256 последним), `db upgrade`, юнит (рядом или `../deploy/systemd`), health, откат симлинка на прошлую версию с проверкой health |
| `scripts/install-libs.sh` | библиотеки: проверенный список или самые новые, проба загрузки, пометка `libs-held` (ADR-0049) |
| `scripts/mkmg-menu.sh` | команда `mkmg` без параметров: меню установленного шлюза, лежит в `/opt/mkmg/menu` |
| `scripts/uninstall.sh [--purge]` | снять своё; `--purge` — БД, данные, конфиг, пользователь; `--purge` снимает и модуль SELinux `mkmg` |
| `deploy/systemd/mkmg-web.service`, `mkmg-policy.service`, `mkmg-test-sink.service` | юниты: веб, policy+выкачка AD, тестовый приёмник (только `--test-sink`) |
| `mkmg-spamd-kam.service`, `mkmg-spamrules.service/.timer`, `mkmg-spamrules-recover.service` | KAM (ADR-0022): второй SpamAssassin на 127.0.0.1:10027; обновление правил раз в сутки; возврат прерванного обновления при загрузке |
| `mkmg-net.path` + `mkmg-net.service`, `mkmg-net-recover.service` | заявки сети (своя очередь `requests-net/`); возврат неподтверждённой сети при загрузке до NetworkManager |
| `mkmg-preview.socket` + `mkmg-preview@.service` | просмотр вложений: `/run/mkmg-preview.sock` (660 root:mkmg), процесс на файл, 512 МБ, 20 с |
| `mkmg-terminal.socket` + `mkmg-terminal@.service` | консоль сервера: `/run/mkmg-terminal.sock` (660 root:mkmg), не больше двух окон |
| `mkmg-console.service`, `mkmg-root.path` + `mkmg-root.service` | консоль HTTPS (mkmg, группа systemd-journal); root-задачи по файлам запросов |
| `/var/lib/mkmg/tls/console.{crt,key}`, `requests/`, `requests-done/`, `tls-upload/` | сертификат консоли (самоподписанный до замены), очередь запросов к root |
| `scripts/failtest.sh`, `scripts/loadtest.sh` | прогоны отказов и нагрузки (только лаборатория с sink) |
| `deploy/selinux/mkmg.te` | модуль SELinux (тип данных шлюза) |
| `scripts/verify.sh --rcpt ящик@домен [--only "слова из названий"]`, `--list`; `scripts/verify_part.py` | стендовый гейт целиком или по разделам (только лаборатория с sink): 140 проверок (PASS) на 20.12.2026, при любом выходе — восстановление стенда (trap EXIT), синтетика `claude-verify-` убирается, кроме попавшего в карантин |
| `scripts/verify-access.sh` | часть гейта: TLS по доменам, исключения, лимит отправителя, второй фактор на имитации MK 2FA |
| `scripts/verify-direct.sh` | часть гейта: прямая доставка по MX (ADR-0048) — второй Postfix в отдельной сети со своим DNS |
| `/etc/mkmg/ad.secret`, `/etc/mkmg/tls/` | пароль учётки AD (root:mkmg 640); самоподписанный сертификат SMTP |
| `/etc/mkmg/mail.key`, `/var/lib/mkmg/quarantine/` | ключ карантина (root:mkmg 640, создаётся один раз, бэкапить вместе с данными); зашифрованные письма |
| `mkmg-report.timer` | каждый час: ежедневный отчёт администратору в час `notify.report_hour`, один раз в день |
| `mkmg-quarantine.timer` | 07:00 ежедневно: истечение срока, чистка журнала, обучение модели |
| `mkmg-qreport.timer` | каждые 5 минут: сводки владельцам ящиков, если по расписанию пора (ADR-0040) |
| `/opt/mkmg/releases/<версия>-<sha12>/venv`, `/opt/mkmg/current` | код (хранятся текущий, предыдущий и 2 новейших) |
| `/etc/mkmg/mkmg.env`, `/var/lib/mkmg` | конфиг до старта, данные |

## Инструменты

`tools/verify.ps1` (ruff + pytest через `tools/run_tests.py`: в два процесса, с `-Changed` — только тесты затронутого; стендовый `scripts/verify.sh` — с 1b, `.venv` на Python 3.12 через uv) · `tools/package.ps1` (wheel + скрипты в `dist/`) · `tools/deploy-stand.ps1` (выкладка на `ssh stand` + проверка соседей) · `tools/graphify.ps1` · `tools/doc_shots.py` (экраны для инструкций: консоль с вымышленными данными → `docs/guide/img`; `--serve` — просто поднять её).

## ADR

`docs/adr/README.md` — 0001…0040.

## Чеклист обновления перед push

Новый модуль/путь · таблица или миграция · эндпоинт · настройка в реестре · скрипт · ADR → строка здесь.
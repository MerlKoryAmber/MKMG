# CHANGELOG

## 19.12.2026 МСК — этап 2: проверки (0.3.0, ветка feature/stage2-checks)

- Фильтр вызывает проверки: MIME, ClamAV (clamd INSTREAM), SpamAssassin (spamd SYMBOLS, входящие); вердикты в `verdicts` (миграция 0004) и заголовки `X-MKMG-*`; чужие `X-MKMG-*` снимаются; проверка не ответила → 75, письмо ждёт в очереди. ADR-0011.
- Как в прежнем шлюзе: SPF во время SMTP (`mkmg-policy`, fail → 550 5.7.23, temperror → 450, внутренние/белые сети не проверяются); DKIM — через SpamAssassin; DMARC не оценивается (явный `not_checked`).
- До правил: вирус и битый MIME → HOLD в очереди Postfix (через отдельный cleanup `mkmg-reinject` — заголовки снаружи ничего не включают).
- Свой Unbound 127.0.0.1:5353 (`dns.mode`: recursive / forward на резолверы хоста); сигнатуры — freshclam с зеркала Microsoft (`av.update_mirror`), официальное отдаёт 403 из РФ.
- `mkmg checks render/apply`; `install.sh` ставит spamassassin, clamd, clamav-data/update, unbound и юниты `mkmg-unbound`, `mkmg-clamd`, `mkmg-freshclam.timer`; `testdata/eml` (чистое, GTUBE, битый MIME, поддельная DKIM; EICAR собирается на лету).
- Стенд: гейт 52/52 (GTUBE 999.8 → доставлен со счётом, EICAR и битый MIME → hold, DKIM-подделка → fail, SPF fail с внешнего адреса → 550, clamd/spamd остановлены → письмо в очереди → после подъёма доставлено; счёт 8 в sink + 2 hold); мутация (антивирус выкл.) → 7 FAIL; `daily.cvd` 28088 → 28207 с зеркала Microsoft. После двух раундов Cursor: MIME в hold только за структуру (огрехи → `defects`), clamd `AlertExceedsMax` → вердикт `partial` вместо «чисто», таймаут SPF из настройки, `trace` с вердиктами. Cursor: 3 раунда, итог 0 критичных / 0 важных. Тесты 132, ruff чисто.
## 19.12.2026 МСК — этап 1b: приём на 25/26, список ящиков из AD, фильтр с gw_id (0.2.0)

- Postfix из настроек (`mkmg postfix apply`: бэкап, `postfix check`, откат файлов, reload): 25 — postscreen (DNSBL, лимиты на IP) → smtpd; 26 — только доверенные сети. ADR-0010.
- Фильтр после очереди `mkmg filter` (pipe): `gw_id`, запись в БД (`messages.queue_id`, миграция 0002), `X-MKMG-ID`, возврат через `sendmail`; любая ошибка → 75, письмо в очереди.
- `mkmg-policy` (127.0.0.1:10040): список ящиков из AD по расписанию (решение владельца; миграция 0003: `ad_addresses`, `ad_unknown`, `ad_sync_state`); 550 только после выкачки, сделанной позже первой попытки; 450 при устаревшем списке и при лежащей БД; защита от пустой/урезанной выкачки.
- CLI: `postfix render/apply`, `trace GW_ID` (БД + журнал по всем queue id), `ad sync/status`; под root команды БД идут от `mkmg`.
- `install.sh`: postfix, openssl, самоподписанный TLS, `/etc/mkmg/ad.secret`, юниты `mkmg-policy`, `mkmg-test-sink` (`--test-sink`, только стенд); firewalld — только с `--open-firewall`. `scripts/verify.sh` — стендовый гейт.
- Реестр: удалена `ad.cache_ttl_seconds` (онлайн-кэш больше не нужен), добавлена 21 настройка почты/AD (en+ru).
- Опции почтового прокси прежнего шлюза как настройки (banner, HELO, reverse DNS клиента, домен отправителя, SMTPUTF8, процессы in/out, TLS-заголовок и журнал, предупреждение о задержке, срок очереди, сети без DNSBL). У прежнего шлюза список DNSBL по умолчанию пуст — у нас тоже. SPF (у прежнего шлюза вкл.) и greylisting (владелец: не нужен) — не на 1b.
- `install.sh --open-firewall`: 25/26 в firewalld (`--add-port`, без reload); uninstall снимает.
- Проверка Cursor р.3: 0/0/4 → исправлено (README, счёт 29, `--purge` при открытых портах, ON_ERROR_STOP в уборке).
- Проверка Cursor р.2: 0/2/5 → исправлено: trap EXIT + выход по INT/TERM, проверка возврата стенда в cleanup, CRLF без склейки, опции прежнего шлюза выровнены (HELO required, домен отправителя на MAIL FROM, журнал TLS исходящих, процессы ≤ 100), uninstall снимает только свои порты.
- Проверка Cursor р.1: 0/2/10 → исправлено (подсказка 450/550, trap в verify.sh, CRLF, переводы строк в настройках, повтор gw_id, reload с восстановлением); №12 не принят с обоснованием.
- Стенд: учётка AD `svc-example` (только чтение, OU=Lab), тестовый ящик `claude-user`; оба next hop → sink; 25/26 открыты в firewalld; гейт 29/29, мутация (проверка AD выкл.) → 3 FAIL, обрыв гейта → стенд восстановлен; соседи живы. Тесты: 77, ruff чисто.
## 19.12.2026 МСК — этап 1a: каркас (0.1.0, ветка feature/stage1a-skeleton)

- Пакет `mkmg` (Python 3.12): конфиг до старта, `gw_id`, модели `messages/recipients/settings/audit`, миграция Alembic 0001.
- Реестр настроек: подписи/пояснения en+ru, тип, единицы, диапазон, дефолт; `set` проверяет и пишет аудит.
- `/health` (200/503 по БД) на `127.0.0.1:8600`; CLI `mkmg`.
- `install.sh`/`uninstall.sh`: PostgreSQL по сокету без пароля, venv-релизы с откатом, без firewalld, без 25/26. ADR-0009.
- Выложено на стенд: health ok; соседи (sshd, nginx, LinuxOps.Web, MK FW, guacd, cockpit) живы; RAM стенда 5.7 ГБ.
- Р.2: релиз на каждый wheel — `releases/<версия>-<sha12>`, рабочий не трогается до health, откат битой сборки той же версии проверен на стенде; чистка старых релизов; веб только 127.0.0.1; `uninstall --purge` останавливается, если БД не снята.
- Тесты: 38, ruff чисто. Проверка Cursor р.1 (0/3/12) исправлена: откат первой установки, пересборка релиза той же версии по sha256, поиск юнита, откат с проверкой health, loopback-only веб, порядок порогов спама, `server_default` статуса получателя, CLI-строки в каталоге, пометка недопустимого сохранённого значения.

## 19.12.2026 МСК — этап 0: ответы владельца, осмотр стенда, проверка р.2–3

- Ответы владельца: только лаба (прод недоступен); на краю DNSBL на подключении + лимиты на IP; порты 25/26 стенда можно занимать; remote — GitHub.
- Осмотр стенда: 25/26 свободны, почтового ПО нет, SELinux permissive, RAM впритык под ClamAV; причина падения сети — юнит LinuxOps `linuxops-browser.path` (передано в LinuxOps).
- Исправления по проверке Cursor р.2 (1a без 25/26, install по этапам, 450 при лежащей БД в ADR-0002, `*.sql` в `.gitignore`) и р.3 (handoff, CHANGELOG, AD в STAND).
- Этап 0 — `РЕАЛИЗОВАНО НО НЕ ПРИНЯТО`.

## 19.12.2026 МСК — этап 0: исправления по проверке Cursor (р.1)

- Одно условие закрытия этапа 0 (PLAN.md §8): ответы 1–3, 9, 11, 12 + осмотр стенда; тестовое письмо — критерий этапа 1b.
- RCPT: недоступна БД → 450, не 550 (§6, проверка 1b).
- Вопрос 15 (порты 25/26, тестовый домен) — в плане, вход в этап 1b.
- Приёмка §9 под текущие роли; install-ready по этапам (консоль — с этапа 5).
- `.gitignore`: дампы, `real-mail/`, `!.env.example`; CLAUDE.md: строка git, одна строка стенда.
- Стенд: у ВМ не поднята сеть (NetworkManager), осмотр отложен.

## 19.12.2026 МСК — этап 0: репозиторий и документы

- git-репозиторий, `.gitignore` (секреты, venv, `graphify-out/`, `tools/.cache/`, реальная почта).
- PLAN.md v3: шлюз заменяет первый шлюз; интерфейс консоли en/ru; роли — пишет Claude, проверяет Cursor; правило «стенд общий — соседей не ломать».
- CLAUDE.md и `.cursor/rules/` — метод из MK FW, адаптирован.
- graphify: хук `.claude/hooks/graphify-gate.ps1`, обёртка `tools/graphify.ps1`.
- `docs/OPEN_QUESTIONS.md`, `docs/STAND.md`, `docs/handoff/CURRENT.md`, ADR-0001…0008.
- Презентация `docs/presentation/` (по v2, устарела — см. её README).
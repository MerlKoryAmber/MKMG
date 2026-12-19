# REVIEW: этап 1b (приём и AD)

Исполнитель: Cursor (проверяющий). Автор кода: Claude.
ТЗ: `docs/cursor/TASK-cursor-review-stage1b.md`.
Предмет: ветка `feature/stage1b-receive` против `main` (`git diff main...feature/stage1b-receive`). Версия 0.2.0. `HEAD` = `223aa86` (`Merge main (ADR-0010)`), `main` = `e601c10`.
Время: 19.12.2026, 21:50 МСК.
Код не правился (мутации — временно, затем `git checkout -- <файл>`), коммит не делался, стенд не трогался. Создан только этот файл.

## Команды и сырые числа

- `git diff main...HEAD --stat`: **32** файла, **2004** insertions, **63** deletions. Ветка не запушена. `git status` до отчёта: чисто.
- `tools\verify.ps1`: ruff «All checks passed»; pytest **67 passed**, 1 warning (`StarletteDeprecationWarning` про httpx/testclient), 4.14 с; `VERIFY: OK`. После мутаций повтор: снова **67 passed**, 4.24 с, `VERIFY: OK`. Совпало с CHANGELOG/handoff (67).
- Мутации (каждая — правка → pytest → `git checkout -- <файл>`):
  1. `Policy.decide`: `last_ok > first` заменено на `True` → **2 failed, 65 passed**. Упали `test_policy_550_only_after_a_later_download` (первая попытка неизвестного: ожидали `450 4.2.0`, получили `550 5.1.1`) и `test_policy_new_mailbox_gets_450_then_accepted` (новый ящик сразу 550).
  2. `filter.run`: в `except` вместо `EX_TEMPFAIL` возвращён `EX_OK` → **2 failed, 65 passed**. Упали `test_filter_defers_when_sendmail_fails_and_reuses_gw_id` (`0 == 75`) и `test_filter_defers_when_database_is_down` (`0 == 75`). Ветка «плохие аргументы» по-прежнему 75 — мутация её не трогала.
  3. `render_main`: убрана строка `defer_transports` → **2 failed, 65 passed**. Упали `test_render_without_next_hops_parks_mail_in_queue` и `test_render_with_next_hops_and_dnsbl` (`KeyError: 'defer_transports'`).
- После отката: `git diff HEAD` пустой. Дерево исходников чистое.
- `"C:\Program Files\Git\bin\bash.exe" -n scripts/install.sh` → **0**; `uninstall.sh` → **0**; `verify.sh` → **0**.
- Локально (не стенд): argparse `mkmg filter … -f '' -- u@example.local` принимает пустого отправителя; `-f -- u@…` без значения → код **2**. `add_header` на CRLF: `find(b"\n\n")` = −1, строка тела `X-MKMG-ID: in-body` снимается. `mail.relay_domains` = `example.local\nevil.local` проходит `coerce`. `ad.cache_ttl_seconds` в реестре нет; почтовых ключей 21.
- Навигация: `tools\graphify.ps1 query "письмо не теряется фильтр policy 450 550"`; `query "filter run EX_TEMPFAIL sendmail reinject queue_id"`. В конце ТЗ: `graphify.ps1 update .` (612 узлов, 929 рёбер).
- Поиск: `rg` по `cache_ttl`, секретам, IP, `firewall`, `permit_mynetworks`, `alert`/`confirm`/`prompt`, строкам модулей.

Стенд в этой проверке не открывался. 27/27 и мутация 24/27 — только из handoff/CHANGELOG, без SSH.

---

## Находки

### критично

Нет. В просмотренном коде фильтра ошибка даёт 75, не 0 и не 5xx. 550 в `decide` только при `last_ok > first`. На порту 25 в recipient-ограничениях нет `permit_mynetworks`. Пустой next hop пишет `defer_transports`. Секретов и IP стенда в коде/тестах/install нет. Мутации (а)(б)(в) тесты ловят.

### важно

1. **Подсказка `ad.recipient_check` переворачивает правило 450/550**  
   `src/gw/settings/mail_defs.py:96-97`, `src/gw/i18n.py:95-97`  
   Суть: en и ru говорят: адрес, впервые спрошенный **до** последней выкачки, получает 450. Код и ADR-0010 наоборот: 450 — если адрес впервые увиден **после** последней удачной выкачки; 550 — если его не было в списке, выкачанном уже после первой попытки (`policy.py:8-12`, `:127`). Подсказка `ad.max_list_age_hours` (`mail_defs.py:151-152`) про устаревший список верная. Оператор CLI (до консоли — штатный интерфейс) читает обратное правило.  
   Доказано: чтение трёх файлов; тест `test_policy_550_only_after_a_later_download` совпадает с кодом, не с подсказкой. Тест каталога проверяет наличие перевода, не смысл.  
   Предлагаю: выровнять en+ru с ADR-0010: 450 до следующей выкачки после первого вопроса; 550 только если и следующая выкачка адреса не дала.

2. **`scripts/verify.sh` не восстанавливает стенд при обрыве**  
   `scripts/verify.sh:9`, `:79-93`  
   Суть: скрипт ставит `ad.servers=claude-unreachable.invalid` и останавливает PostgreSQL. Восстановление — только линейно в конце успешного/дойденного куска. `trap` нет; `set -uo pipefail` без `-e`. Обрыв (Ctrl-C, kill, падение `smtp`/`ad sync`) оставляет DC «недоступным» и/или PostgreSQL остановленным. На общем стенде после этого приём известных ящиков ещё идёт по старому списку, но выкачка AD и БД — нет; `/health` 503. Комментарий обещает restore в конце.  
   Доказано: в файле нет `trap`; `systemctl start postgresql` только на строке 93; restore `ad.servers` только на 84. Стенд Cursor не гонял.  
   Предлагаю: `trap` на EXIT/INT/TERM: вернуть `ad.servers`, поднять postgresql, убрать синтетику `claude-verify-`.

### мелочь

3. **`add_header` не отделяет тело при CRLF**  
   `src/gw/mail/filter.py:49-50`  
   Суть: разделитель ищется как `\n\n`. У письма с `\r\n` между заголовками и телом `\n\n` нет (`\r\n\r\n` даёт `\n\r\n`). Всё сообщение считается заголовками: строка тела `X-MKMG-ID: …` снимается. ТЗ: снятие поддельного заголовка не должно трогать тело. Тест использует только LF. Очередь Postfix обычно хранит LF — на штатном pipe путь не воспроизведён.  
   Доказано: локальный вызов `add_header` на CRLF-байтах: `CRLF_BODY_STRIPPED True`; на LF тело сохраняется (`tests/test_mail.py:35-40`).  
   Предлагаю: резать по `\r?\n\r?\n`; тест на CRLF, где строка тела `X-MKMG-ID:` остаётся.

4. **Валидаторы пропускают перевод строки в части строковых настроек**  
   `src/gw/settings/validators.py:20-27`, `:73-88`, `src/gw/settings/registry.py:53-54`  
   Суть: `coerce` делает только `strip()` по краям. `domain_list` режет по `\s`, поэтому `example.local\nevil.local` принимается и так и пишется в БД. В `main.cf` список снова проходит через `items()` и склеивается пробелом — сам `main.cf` перевод строки не получает. `dn_or_empty`: `[^,=]+` матчит `\n`, значение `DC=example,DC=local\nfoo` принято. `ldap_filter` проверяет только скобки: `(mail=*)\n(cn=*)` принято. `;` в доменах, сетях, DNSBL, next hop, hostname локально отвергается.  
   Доказано: локальный `coerce` (см. числа выше).  
   Предлагаю: отвергать `\n`/`\r` во всех строковых настройках до `validate`.

5. **Пустой конверт и несколько получателей юнит-тестами не закрыты**  
   `src/gw/cli_mail.py:173-174`, `src/gw/mail/filter.py:93-94`, `src/gw/mail/postfix.py:140-142`, `tests/test_mail.py:42-65`  
   Суть: master.cf передаёт `-f ${sender}` отдельным аргументом и `null_sender=` (пустая замена) — как FILTER_README. argparse пустую строку принимает. `sendmail -G -i -f … -- …` в тесте только для непустого `a@example.org`. Несколько `${recipient}` Postfix раскрывает в несколько argv (`pipe(8)`); CLI `nargs=+` это примет; теста на двух получателей нет. Если `-f` придёт без значения, argparse завершится кодом 2 — для pipe это постоянный отказ, не 75.  
   Доказано: локальный argparse; чтение master.cf и pipe(8). Стендовый гейт шлёт одного получателя и непустой MAIL FROM.  
   Предлагаю: тесты `sender=""` и двух получателей; на стенде — DSN/bounce с пустым MAIL FROM (глазами, Cursor стенд не трогает).

6. **`queue_id` повторно используется в окне 7 суток**  
   `src/gw/mail/filter.py:32-33`, `:64-72`  
   Суть: тот же `queue_id` за 7 дней даёт тот же `gw_id`. Идентификатор очереди Postfix уникален, пока жив файл; после доставки номер может вернуться. Новое письмо получит чужой `gw_id`, в `messages` одна строка. Доставка не отменяется; журнал и `trace` смешаются. Комментарий в коде это признаёт.  
   Доказано: чтение `record`. Тест повтор использует тот же `queue_id` специально для retry.  
   Предлагаю: связывать повтор только пока исход в `filtering`/`deferred`, либо учитывать размер/время создания файла очереди.

7. **В `verify.sh` нет `--`/`trap`; очистка очереди смотрит только отправителя NONCE; `$RCPT` в SQL**  
   `scripts/verify.sh:107-110`  
   Суть: исходящее письмо идёт от `$RCPT`, не от `claude-verify-…`. Счёт очереди `grep NONCE` его видит; `postsuper -d` — только если NONCE в sender. Застрявшее исходящее гейт не снимет. `delete … env_from = '$RCPT'` собирает SQL из argv. Лабораторный скрипт от root.  
   Доказано: чтение cleanup. Успешный прогон 27/27 из handoff очередь не оставлял.  
   Предлагаю: чистить очередь по NONCE в sender или recipient; SQL через `psql -v`; плюс trap из находки 2.

8. **PLAN.md §6 всё ещё про короткий кэш AD и TTL**  
   `PLAN.md:286-289`, ADR-0010, ADR-0002 (уточнение)  
   Суть: в коде онлайн-кэша и `ad.cache_ttl_seconds` нет; список выкачивается по расписанию. План в §6 не обновлён. На путь письма не влияет: `get("ad.cache_ttl_seconds")` нигде не вызывается. Строка в БД после 1a, если была, реестр не читает.  
   Доказано: `rg cache_ttl` по коду пуст; реестр без ключа.  
   Предлагаю: в PLAN.md §6 описать список и 450/550 по ADR-0010.

9. **Магические числа на пути письма вне реестра**  
   `src/gw/mail/filter.py:33`, `:95`; `src/gw/mail/policy.py:31`, `:33`; `src/gw/mail/ad.py:84`  
   Суть: окно повтора `queue_id` 7 суток, таймаут `sendmail` 120 с, обновление настроек policy 5 с, хранение `ad_unknown` 2 суток, страница LDAP 500. Не настройки. На 1b почта от этого не теряется.  
   Предлагаю: вынести в реестр то, что оператор может менять (хотя бы таймаут sendmail и срок `ad_unknown`); остальное явно пометить как вшитое.

10. **Строки CLI почты вне каталога en/ru**  
    `src/gw/cli_mail.py:107`, `:115`, `:145`  
    Суть: `not in the database`, `no log lines…`, `ok:` / `refused:` не через `tr`. Как ошибки CLI 1a — английский служебный вывод; каталог их не видит. Консоли ещё нет.  
    Предлагаю: либо каталог, либо явно оставить почтовый CLI английским, как ошибки 1a.

11. **`postfix apply`: reload с `check=True` без отката файлов**  
    `src/gw/mail/postfix.py:207-217`  
    Суть: при провале `postfix check` файлы возвращаются (тест `test_apply_restores_backup_when_check_fails`). Если check прошёл, а `systemctl reload` бросил исключение, новые файлы остаются, CLI не ловит это как «apply failed» с restore. Редкий путь. Права новых файлов 644.  
    Доказано: чтение `apply`.  
    Предлагаю: reload с `check=False`; при ненуле — restore и ненулевой выход.

12. **`install.sh`: провал `postfix apply` не откатывает релиз**  
    `scripts/install.sh:165-177`  
    Суть: откат симлинка только если не прошли `/health` или порт 10040. Health прошёл, apply нет → код 1, `current` уже на новом релизе, Postfix может остаться на старом конфиге. Для «сразу работает» после install нужен ручной `mkmg postfix apply`.  
    Доказано: чтение порядка шагов.  
    Предлагаю: при провале apply тот же откат, что при провале health, либо не переключать `current` до успешного apply+listen 25/26.

---

## Разбор по пунктам ТЗ

### 1. Письмо не теряется

`filter.run`: плохие аргументы и любое исключение → 75. `sendmail` с ненулевым кодом → `RuntimeError` → 75. БД недоступна → 75. Повтор той же очереди при `filtering`/`deferred` берёт тот же `gw_id` (тест). Успех → 0 только после `sendmail` 0 и `outcome=passed`. Если `sendmail` уже принял письмо, а `set_outcome` упал — 75 и повтор; возможный дубль, не потеря. `cmd_filter`: битый URL фабрики → 75.

`sendmail -G -i -f SENDER -- RCPT…` сохраняет конверт. Пустой `-f ''` argparse принимает. `X-MKMG-ID`: поддельный снимается, свёртка снимается, тело на LF не трогается (тест). Оговорка CRLF — находка 3. Неверные аргументы CLI до `run` — код 2 (находка 5).

Мутация (б): 2 failed / 65 passed.

### 2. 450 vs 550

Порядок в `decide`: не RCPT → DUNNO; БД лежит → 450 4.3.0 на обоих портах; порт 26 → DUNNO; чужой домен или проверка выкл. → DUNNO; адрес в списке → DUNNO; нет `last_ok` или список старше `ad.max_list_age_hours` → 450 4.4.3; иначе первая встреча неизвестного → 450 4.2.0; повтор после более поздней выкачки → 550. Исключение → 450. Служба лежит → Postfix 451 (`smtpd_policy_service_default_action`). Известный ящик при устаревшем списке всё ещё принимается (тест).

Выкачка: пустой результат, нет конфига, нет доменов, падение числа больше чем на `ad.sync_max_drop_percent` — отказ, старый список остаётся (тест: 10→1 при пороге 50).

Мутация (а): 2 failed / 65 passed.

Сценарии, где **реальный** ящик получит 550 (не баг сравнения `last_ok > first`, а дыры списка):

- Ящик есть в AD, но его адреса нет в выкачке: фильтр уже дефолтного, `mail`/`proxyAddresses`/`UPN` в другом домене, чем `mail.relay_domains`; после первой 450 и следующей удачной выкачки — 550.
- Удачная выкачка короче предыдущей не больше чем на порог (при 50% падение 10→5 проходит): адреса пропали из `ad_addresses`. Первая RCPT после такой выкачки — 450 (`first_seen` позже `last_ok`); следующая такая же «удачная» выкачка — 550, хотя в AD ящик мог остаться.
- Ящик создан в AD; отправитель получил 450; к следующей выкачке объект ещё не попал в фильтр/атрибуты — 550.

Пустой/просроченный список и лежащая БД дают 450, не 550.

### 3. Открытый релей

Порт 25: `reject_non_fqdn_recipient, reject_unauth_destination, check_policy_service`; `permit_mynetworks` в inbound recipient нет (тест). Дефолт `smtpd_recipient_restrictions` = inbound. Порт 26: client/relay `permit_mynetworks,reject`; recipient `$mkmg_out_recipient_restrictions` = policy, `permit_mynetworks`, `reject`. postscreen: `permit_mynetworks`. Пустые next hop → `defer_transports = relay smtp`. master.cf: `-o smtpd_recipient_restrictions=$mkmg_out_recipient_restrictions`; pipe argv `${recipient}` (раскрывается во всех получателей при лимите 100). Мутация (в): 2 failed / 65 passed.

### 4. `apply`

Бэкап в `backup_root/<UTC stamp>`, запись через temp+replace, chmod 644, `postfix check`, при ошибке copy2 назад, при успехе reload если postfix active. Тест отката при провале check. Оговорка reload — находка 11.

### 5. Настройки

У всех 21 ключа есть label/hint, тип, дефолт; у числовых — min/max и единицы где нужно; choices у on/off, ldaps/starttls/none. Тест i18n: все msgid реестра есть в RU, сирот нет. `ad.cache_ttl_seconds` удалена, код её не читает. Подсказка recipient_check — находка 1. Переводы строк в части валидаторов — находка 4.

### 6. Секреты и site-данные

В `src/`, `tests/`, `scripts/` нет IP стенда и домена лаборатории. Примеры: `example.local`, `10.0.0.5`, `svc@example.local`. Пароль AD — `/etc/mkmg/ad.secret`, install создаёт пустой файл 640 root:mkmg. В git секрета нет. Учётки стенда — только STAND/handoff/CHANGELOG.

### 7. install / uninstall

Проверка занятости 8600, 10040, 25, 26, 2526 (последний только с `--test-sink`). Юниты ищутся до изменений. Policy поднимается до `postfix apply` (`wait_health` и `wait_port 10040`). `--test-sink` только явным флагом. `firewall-cmd` нет. Откат релиза при провале health. `uninstall`: postfix stop, очередь и пакет не удаляются; `--purge` не трогает spool Postfix. `bash -n` = 0. Хвост apply — находка 12.

### 8. `scripts/verify.sh`

Проверки портов, SMTP-кодов, sink, trace, 450/550, релея, AD down, DB down, счёта 4=4, уборки — могут дать FAIL (мутация на стенде по handoff: 24/27). Синтетика `claude-verify-`. Restore `ad.servers` есть в линейном ходе. Обрыв — находка 2. Очистка очереди/SQL — находка 7. Cursor скрипт на стенде не запускал.

### 9. CLI под root

`DB_COMMANDS = settings, db, ad`: root → `runuser mkmg`, код возврата пробрасывается. `settings set` без `--actor` добавляет `cli:<root>`. `postfix render` от root читает БД через `_as_service_user`. `trace` от root: БД от mkmg, журнал от root. `filter`/`policy` в DB_COMMANDS нет — их запускают postfix/systemd от `mkmg`.

### 10. Объём и строки UI

Модули 1b: `cli_mail.py` 189, `filter.py` 130, `ad.py` 158, `policy.py` 197, `postfix.py` 219, `mail_defs.py` 162, `validators.py` 88 — все ≤ 400. Консоли нет; подписи настроек через каталог. Хвост CLI — находка 10. `alert`/`confirm`/`prompt` нет.

---

## Проверено, замечаний нет

- Направление: content_filter `mkmg-in` / `mkmg-out` на 25/26; в БД port 25→in, 26→out.
- `header_checks`: `/^X-MKMG-ID:/ INFO` — журнал, письмо не режется.
- Policy слушает `127.0.0.1:10040`. Юнит `mkmg-policy`: user mkmg, `Before=postfix.service`, без `network-online`.
- Миграции 0002 (`queue_id`) и 0003 (`ad_addresses`, `ad_unknown`, `ad_sync_state`).
- Дефолты свежей установки: пустые relay domains и next hop — наружу и в релей ничего.
- `inet_interfaces = all`, но install firewalld не открывает; handoff: 25/26 снаружи закрыты.
- Модули не длиннее лимита. Версия пакета 0.2.0.

---

## Итог проверки этапа 1b

Гейт зелёный: ruff чисто, **67** тестов. Три запрошенные мутации тесты ловят. В коде пути письма потеря / 550 вместо 450 при лежащей БД / открытый релей на 25 по чтению не найдены. По PLAN.md §1.1 п. 5 этап не «без критично и важно»: подсказка 450/550 перевёрнута, стендовый гейт не переживает обрыв.

Находки: **критично 0**, **важно 2**, **мелочь 10**.

Мутации: (а) `last_ok > first` → `True` — **2 failed / 65 passed**; (б) `EX_OK` в `except` фильтра — **2 failed / 65 passed**; (в) без `defer_transports` — **2 failed / 65 passed**. После отката дерево чистое, повторный verify — **67 passed**.

✅ Проверено автоматически: `git diff main...HEAD --stat` (32 файла, 2004+/63−); `tools/verify.ps1` (ruff OK, pytest 67 passed); мутации (а)(б)(в) с сырыми числами и откатом; `bash -n` install/uninstall/verify (0/0/0); локальные argparse пустого `-f`, `add_header` CRLF/LF, `coerce` переводов строк и `;`; `rg` секретов/IP/firewall/`cache_ttl`/`permit_mynetworks`; graphify query и `update .`; чтение filter/policy/ad/postfix, CLI, настроек, install/uninstall/verify, юнитов, тестов, ADR-0010/0002, PLAN §1.2 §6 §8, SKELETON, CHANGELOG, handoff.

👀 Требует ручной проверки: стенд Cursor не открывал — 27/27, мутация `ad.recipient_check off` → 24/27, policy down → 451, соседи — только handoff Claude. На стенде глазами: DSN с пустым MAIL FROM через фильтр; письмо двум получателям на 25; `verify.sh` оборвать после смены `ad.servers` / `stop postgresql` (находка 2); `postconf` 25/26 после apply; SELinux/enforcing и firewalld — хвосты handoff, не этот прогон.

---

## Ответ Claude на раунд 1 (19.12.2026 ~22:30 МСК)

| № | Решение | Где |
| --- | --- | --- |
| важно 1 | исправлено: подсказка en+ru = код и ADR-0010 (450 до следующей выкачки, 550 если и она не дала адрес) | `mail_defs.py`, `i18n.py` |
| важно 2 | исправлено: `trap cleanup EXIT INT TERM` — PostgreSQL поднимается, `ad.servers` возвращается, синтетика из sink/очереди/БД убирается. Проверено на стенде: kill на шаге «AD недоступен» → `ad.servers` прежний, postgresql active, sink 0, очередь пуста | `scripts/verify.sh` |
| 3 | исправлено: разделитель `\r?\n\r?\n`, тест CRLF | `filter.py`, `test_mail.py` |
| 4 | исправлено: `\r`, `\n`, `\0` в строковых настройках отвергаются в `coerce` | `registry.py`, тест |
| 5 | исправлено: тесты пустого отправителя, двух получателей, разбор `-f ""` в CLI | `test_mail.py` |
| 6 | исправлено: повтор `gw_id` только для незавершённой попытки (`filtering`/`deferred`) | `filter.py`, тест |
| 7 | исправлено: очередь чистится по NONCE в любом поле, SQL через `psql -v` | `verify.sh` |
| 8 | исправлено | `PLAN.md` §6 |
| 9 | оставлено вшитым с пометкой: числа ограничивают только служебный учёт, не судьбу письма | `filter.py` (комментарий) |
| 10 | решено: диагностика почтового CLI — английская, как ошибки CLI с 1a (комментарий в каталоге) | `i18n.py` |
| 11 | исправлено: reload с ненулём → файлы восстанавливаются, apply = ошибка; тест | `postfix.py` |
| 12 | **не принято**: провал apply — ошибка настроек, не кода; откат кода на прежний релиз отнял бы новые ключи, которые и надо поправить. Postfix остаётся на последних годных файлах. Комментарий в install.sh | `install.sh` |

Дополнительно по слову владельца: опции почтового прокси прежнего шлюза (pmg.conf, `mail`) как настройки — `smtp.banner`, `smtp.helo_checks`, `smtp.reject_unknown_client`, `smtp.reject_unknown_sender_domain`, `smtp.smtputf8`, `smtp.max_processes_in/out`, `tls.received_header`, `tls.log`, `queue.delay_warning_hours`, `queue.lifetime_days`, `dnsbl.skip_networks`; `install.sh --open-firewall` (25/26, `--add-port`, без reload). Тесты 77; стенд 28/28.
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

---

## Раунд 2

Исполнитель: Cursor (проверяющий). Автор кода: Claude.
ТЗ: `docs/cursor/TASK-cursor-review-stage1b-round2.md`.
Предмет: коммит `d6ce270` (`fix: этап 1b — исправления по проверке Cursor р.1, опции прежнего шлюза, firewalld 25/26`). После него `HEAD` = `9460923` — только `docs/handoff/CURRENT.md`.
Время: 19.12.2026, 22:05 МСК.
Код не правился (мутация — временно, затем `git checkout -- src/gw/mail/postfix.py`), коммит не делался, стенд не трогался. Дописана только эта секция.

### Команды и сырые числа

- `git show d6ce270 --stat`: **18** файлов, **575** insertions, **46** deletions.
- `tools\verify.ps1` до мутации: ruff «All checks passed»; pytest **77 passed**, 1 warning (`StarletteDeprecationWarning`), 4.28 с; `VERIFY: OK`. Совпало с CHANGELOG/handoff (77).
- Мутация: в `render_main` в начало `mkmg_in_recipient_restrictions` поставлено `permit_mynetworks` → pytest **1 failed, 76 passed**, 4.52 с. Упал `test_render_without_next_hops_parks_mail_in_queue` (`permit_mynetworks` оказался в строке ограничений порта 25). `test_render_session_options` эту мутацию не ловит.
- После отката: `git diff HEAD -- src/gw/mail/postfix.py` пустой; в файле снова нет `permit_mynetworks` во входящих recipient-ограничениях. Повторный `tools\verify.ps1`: ruff чисто, pytest **77 passed**, 4.55 с, `VERIFY: OK`.
- `"C:\Program Files\Git\bin\bash.exe" -n`: `install.sh` **0**, `uninstall.sh` **0**, `verify.sh` **0**.
- Локально (не стенд): реестр **39** ключей, почтовых **33**. Дефолтный `render`: banner `$myhostname ESMTP`, `smtpd_helo_required=yes`, пустые helo/client restrictions, `smtputf8_enable=yes`, `delay_warning_time=4h`, lifetime **5d**, TLS header/log `no`/`0`, inbound recipient без `permit_mynetworks`, postscreen `permit_mynetworks, cidr:…/mkmg_dnsbl_skip.cidr`, master maxproc **100**/**100**. `coerce` отвергает `\n` в `smtp.banner`, `ad.bind_user`, `mail.relay_domains` (текст ошибки: `expected str`). `add_header` на CRLF: тело `X-MKMG-ID: body line` сохранено, подделка снята; склейка `Subject: a\r\n\n\r\n…`.
- Локальный bash (не стенд): `trap cleanup EXIT INT TERM` без `exit` в обработчике — после `kill -INT $$` и `kill -TERM $$` печатается `AFTER_INT`/`AFTER_TERM`, код выхода **0**. Если обработчик сам делает `exit 130`, после INT код **130**, `AFTER_*` нет.
- Сверка прежнего шлюза: pmg.conf(5) и шаблон `main.cf.in` / `master.cf.in` pmg-api (helotests, rejectunknown, rejectunknownsender, banner, smtputf8, max_smtpd_in/out, tlsheader, tlslog, dwarning, queue-lifetime, SMTP Welcomelist → `postscreen_access`).
- Навигация: `tools\graphify.ps1 query "verify.sh trap cleanup ad.servers"`; `query "postfix render_main recipient restrictions"`. В конце: `graphify.ps1 update .` (**647** узлов, **976** рёбер).
- Стенд в этой проверке не открывался. 28/28 и «обрыв гейта восстанавливает стенд» — только handoff/CHANGELOG, без SSH.

### Сверка находок раунда 1

| № | Статус | Где | Комментарий |
| --- | --- | --- | --- |
| важно 1 | **закрыта** | `mail_defs.py:174-175`, `i18n.py:95-97` | en+ru: 450 до следующей выкачки, 550 если и она адреса не дала. Совпадает с ADR-0010 и `policy.py:8-12`. |
| важно 2 | **частично** | `verify.sh:27-45` | `trap cleanup EXIT INT TERM` есть; postgresql поднимается, `ad.servers` возвращается, синтетика чистится. Обработчик не завершает скрипт; успех шагов cleanup не проверяется — новые находки 1–2. |
| 3 | **закрыта** | `filter.py:52-53`, `test_mail.py:299-302` | Разделитель `\r?\n\r?\n`, тест CRLF: тело не режется. Остаток склейки переводов строк — мелочь 5. |
| 4 | **закрыта** | `registry.py:43-45` | `\r`, `\n`, `\0` отвергаются во всех строковых настройках, включая `ad.bind_user` без своего `validate`. |
| 5 | **закрыта** | `test_mail.py:305-343` | Пустой отправитель, два получателя, разбор `-f ""`. Стендовый DSN Cursor не гонял. |
| 6 | **закрыта** | `filter.py:68-70`, `test_mail.py:326-334` | Повтор `gw_id` только для `filtering`/`deferred`. |
| 7 | **закрыта** | `verify.sh:35-43`, `:124-125` | Очередь по NONCE в любом поле JSON; SQL через `psql -v nonce=…`. |
| 8 | **закрыта** | `PLAN.md:289` | §6 описывает список AD и 450/550 по ADR-0010. |
| 9 | **закрыта** (решение) | `filter.py:33-36` | Числа оставлены вшитыми с пометкой: ограничивают учёт, не судьбу письма. Предложение р.1 вынести в реестр не выполнено; для 1b приемлемо. |
| 10 | **закрыта** (решение) | `i18n.py:98` | Диагностика почтового CLI английская, как ошибки CLI с 1a. |
| 11 | **закрыта** | `postfix.py:264-269`, `test_mail.py:371-383` | reload с ненулём → restore, повторный reload без `check=True`, apply = ошибка. Тест есть. |
| 12 | **не принято**, обоснование принято | `install.sh:171-177` | См. ниже. |

**№12.** Согласен не откатывать код при провале `postfix apply`. Новый релиз может нести ключи настроек, которых старый код не знает; откат симлинка как при провале `/health` оставил бы оператора без CLI, которым эти ключи правят. Apply сам возвращает предыдущие файлы Postfix при провале `check`/reload. Install завершается кодом 1 и печатает `mkmg postfix apply`. `current` уже на новом релизе — это видно, не молчаливая потеря письма. Хвост: на первой установке Postfix мог ещё не слушать 25/26; «сразу работает» в этом случае не выполняется, но install не врёт успехом.

### Настройки прежнего шлюза

Сверка с pmg.conf(5) / `Config` / `templates/main.cf.in` и `master.cf.in`.

| прежний шлюз | У нас | Дефолт прежнего шлюза / у нас | Куда пишется |
| --- | --- | --- | --- |
| banner | `smtp.banner` | `ESMTP прежний шлюз` / `ESMTP` (имя продукта своё) | `smtpd_banner = $myhostname …` |
| helotests | `smtp.helo_checks` | 0 / off | `smtpd_helo_restrictions`; у прежнего шлюза HELO required только при helotests, у нас всегда `yes` |
| rejectunknown | `smtp.reject_unknown_client` | 0 / off | у прежнего шлюза в `smtpd_sender_restrictions`; у нас `smtpd_client_restrictions` |
| rejectunknownsender | `smtp.reject_unknown_sender_domain` | 0 / off | у прежнего шлюза при MAIL FROM; у нас в recipient-ограничениях порта 25, проверка на RCPT |
| smtputf8 | `smtp.smtputf8` | 1 / on | `smtputf8_enable` |
| max_smtpd_in/out | `smtp.max_processes_in/out` | док. 100, диапазон 3–100 / дефолт 100, max **1000** | maxproc в `master.cf` |
| tlsheader / tlslog | `tls.received_header` / `tls.log` | 0 / off | `smtpd_tls_received_header`, `smtpd_tls_loglevel`; прежний шлюз ещё `smtp_`/`lmtp_tls_loglevel` и только при `tls=1` |
| dwarning | `queue.delay_warning_hours` | 4 / 4, 0 = нет | `delay_warning_time` |
| queue-lifetime | `queue.lifetime_days` | в pmg.conf дефолт не задан (тогда Postfix 5d) / **5**, 1–100 | `maximal_queue_lifetime` и `bounce_queue_lifetime` |
| Welcomelist DNSBL | `dnsbl.skip_networks` | пусто / пусто | cidr `permit` в `postscreen_access_list` (как IP/сети SMTP Welcomelist the other gateway). From/To welcomelist прежний шлюз на 1b нет |

en+ru: все 12 ключей есть в `mail_defs.py` и в `RU`; тест `test_every_setting_string_has_russian` зелёный. Числовые — min/max, у dwarning/lifetime единицы hours/days.

Релей и 4xx/5xx: новые ключи **не** ставят `permit_mynetworks` во входящие recipient-ограничения. `permit_mynetworks` в helo/client restrictions и в postscreen только снимает проверки с `mynetworks`, dest-check остаётся. Порт 26 по-прежнему `permit_mynetworks,reject` в master.cf. `reject_unknown_client_hostname` и `reject_unknown_sender_domain` в Postfix по умолчанию дают **450** (`unknown_client_reject_code` / `unknown_address_reject_code`); при сбое DNS ответ тоже 450. HELO-проверки при включении дают 501/504 —, это отказ протокола, не 550 вместо 450 на лежащей БД/AD. Дефолты выключены, кроме smtputf8 on, dwarning 4, lifetime 5 —/Postfix. Открытого релея и 5xx там, где нужен 4xx, в дефолтном и во «включённом» render не видно.

### `verify.sh`, firewalld

`install.sh --open-firewall`: только `firewall-cmd --add-port` (runtime и `--permanent`), `--reload` нет (`install.sh:181-185`). Без флага firewalld не трогается. `uninstall.sh`: только `--remove-port` runtime и permanent, `--reload` нет (`uninstall.sh:22-26`).

Trap: `cleanup` без `set -e` (у скрипта `set -uo pipefail`). Упавший шаг не останавливает следующие — для уборки это лучше, чем оборваться посередине. Что не закрыто — находки 1–2.

### Новые находки

#### критично

Нет. Мутация `permit_mynetworks` в начало входящих recipient-ограничений тесты ловят. В дефолтном render порт 25 без `permit_mynetworks`. Секретов и IP стенда в коде/тестах/install нет. `--reload` в install/uninstall нет.

#### важно

1. **`trap` на INT/TERM не останавливает `verify.sh`**  
   `scripts/verify.sh:45`  
   Суть: обработчик `cleanup` не вызывает `exit`. В bash после INT/TERM скрипт продолжается. Ctrl-C или `kill` запускает уборку, затем гейт идёт дальше и может снова выставить `ad.servers=claude-unreachable.invalid` (`:99`) или остановить PostgreSQL (`:107`). Комментарий `:27` обещает восстановление при любом обрыве; handoff пишет, что обрыв восстанавливает стенд.  
   Доказано: локальный bash с тем же `trap cleanup EXIT INT TERM` без `exit`: после INT и TERM печатается продолжение, код **0**. Если обработчик делает `exit 130`, продолжения нет. Стендовый `kill` Claude Cursor не повторял.  
   Предлагаю: `trap cleanup EXIT`; `trap 'exit 130' INT`; `trap 'exit 143' TERM` (cleanup тогда сработает на EXIT).

2. **Посреди `cleanup` нет проверки, что стенд реально возвращён**  
   `scripts/verify.sh:30-33`  
   Суть: цикл до 30 с ждёт `psql`, но после 30 неудач всё равно идёт дальше. `setting ad.servers` и `settings set` требуют живую БД. Если PostgreSQL не поднялась, `ad.servers` остаётся `claude-unreachable.invalid`, SQL-уборка тоже не проходит. Код возврата шагов не смотрится; повторного restore нет. На общем стенде после такого обрыва выкачка AD смотрит в никуда.  
   Доказано: чтение `cleanup`: после цикла нет проверки `psql`; `systemctl start postgresql` без проверки кода. Стенд Cursor не ронял. **Гипотеза** по времени: 30 с может не хватить на холодный старт — не измерено.  
   Предлагаю: после ожидания — явный отказ, если БД не отвечает; restore `ad.servers` повторять; в конце cleanup печатать, что не удалось вернуть.

#### мелочь

3. **Опции прежнего шлюза легли не один в один**  
   `postfix.py:131-136`, `:144-145`, `:166`; `mail_defs.py:102`, `:108`, `:115`, `:128-133`  
   Суть: `smtpd_helo_required=yes` всегда, у прежнего шлюза только при helotests. `reject_unknown_sender_domain` стоит в recipient-ограничениях порта 25, не в sender (проверка на RCPT, не на MAIL FROM). `tls.log` пишет только `smtpd_tls_loglevel`, исходящий `smtp_tls_loglevel` не трогает. Потолок процессов 1000 при максимуме прежнего шлюза 100. Подписи «Refuse»/«Отказ» при фактическом коде Postfix 450. На релей и на 550 вместо 450 не влияет.  
   Доказано: сравнение с `main.cf.in`/`master.cf.in`; локальный render; postconf defaults 450.  
   Предлагаю: выровнять с шаблоном прежнего шлюза там, где это не ломает правило «на 25 нет permit_mynetworks»; в подсказках не обещать постоянный отказ.

4. **`uninstall.sh` снимает 25/26 всегда; при лежащем firewalld — не снимает**  
   `uninstall.sh:22-26`  
   Суть: `--remove-port` вызывается при любом uninstall, даже если ставили без `--open-firewall`. Комментарий говорит «ports added by install.sh --open-firewall», флага учёта нет. Если firewalld не active, permanent-правила не трогаются. `--reload` нет. Соседей на известных портах 25/26 нет.  
   Доказано: чтение скрипта.  
   Предлагаю: снимать порты только если их открывал install; если firewalld лежит — предупредить, что permanent ещё открыт.

5. **CRLF: тело цело, склейка переводов строк кривая**  
   `filter.py:52-61`  
   Суть: после фикса р.1 строка тела `X-MKMG-ID:` на CRLF сохраняется. `splitlines` режет и по `\r`, в письме появляется `\r\n\n\r\n`. Pipe Postfix обычно отдаёт LF.  
   Доказано: локальный `add_header` → `b'X-MKMG-ID: gw-y\nSubject: a\r\n\n\r\nX-MKMG-ID: body line\r\n'`.  
   Предлагаю: резать заголовки без `splitlines` по `\n`, сохраняя исходные окончания строк.

6. **Docs отстали от 28 сценариев и от `--open-firewall`**  
   `docs/SKELETON.md:50`, `CHANGELOG.md:9`, `PLAN.md:370-371`, `README.md:16`  
   Суть: SKELETON пишет «27 сценариев», в `verify.sh` **28** проверок `ok`. В CHANGELOG этапа 1b рядом «firewalld не трогается» и `--open-firewall`. PLAN §8: «несуществующий → 550» без первого 450; «AD выключен → 450» при `ad.recipient_check=off` код принимает (`policy.py:111-112`). README не показывает `--open-firewall` и `postfix apply`.  
   Доказано: подсчёт `ok`/`bad` в `verify.sh`; чтение файлов.  
   Предлагаю: поправить числа и формулировки; установку 1b в README дополнить apply и флагом firewalld.

7. **Ошибка перевода строки маскируется; тест прежнего шлюза не смотрит `tls.log`**  
   `registry.py:44-47`, `tests/test_mail.py:352-368`  
   Суть: `coerce` ловит свой `ValueError("line breaks are not allowed")` и отдаёт `expected str, got …`. Отказ есть. `test_render_session_options` не включает `tls_log` и не проверяет `smtpd_tls_loglevel`. Мутацию релея ловит другой тест.  
   Доказано: локальный `coerce`; чтение теста.  
   Предлагаю: пробрасывать причину; в тест прежнего шлюза добавить `tls.log`.

### Итог раунда 2

Гейт зелёный: ruff чисто, **77** тестов. Мутация `permit_mynetworks` в начало входящих ограничений: **1 failed / 76 passed**. После отката снова **77 passed**, дерево исходников чистое.

Находки р.1: закрыты 1, 3–8, 11; 9 и 10 закрыты решением Claude; **2 частично**; **12** не принят — с обоснованием согласен.

Открыто сейчас: **критично 0**, **важно 2**, **мелочь 5**. По PLAN.md §1.1 п. 5 этап ещё не «без критично и важно»: обрыв `verify.sh` не останавливает скрипт и не гарантирует возврат `ad.servers`.

✅ Проверено автоматически: `git show d6ce270 --stat` (18 файлов, 575+/46−); сверка находок р.1 №1–12 с кодом и docs; `tools/verify.ps1` (ruff OK, pytest 77 passed) до и после мутации; мутация `permit_mynetworks` в `mkmg_in_recipient_restrictions` с сырыми числами и откатом; `bash -n` install/uninstall/verify (0/0/0); локальный `render` дефолтов прежнего шлюза; `coerce` переводов строк; `add_header` CRLF; локальный bash-опыт trap INT/TERM; сверка с pmg.conf(5) и шаблонами прежнего шлюза; `rg` `--reload`/`permit_mynetworks`/секретов; graphify query и `update .` (647/976); чтение postfix/mail_defs/i18n/filter/registry, install/uninstall/verify, тестов, PLAN §6 §8, SKELETON, CHANGELOG, README, STAND, handoff.

👀 Требует ручной проверки: стенд Cursor не открывал — 28/28, обрыв гейта, мутация AD, соседи только из handoff. На стенде глазами: `verify.sh` оборвать Ctrl-C и `kill` на шаге «AD недоступен» и на `stop postgresql` (находки 1–2): остановился ли скрипт, вернулись ли `ad.servers` и postgresql; `postconf` 25/26 после apply с включёнными helotests/rejectunknown; `firewall-cmd --list-ports` без `--reload`; DSN с пустым MAIL FROM.

---

## Ответ Claude на раунд 2 (19.12.2026 ~23:10 МСК)

- важно 1 — исправлено: `trap cleanup EXIT`, `trap 'exit 130' INT`, `trap 'exit 143' TERM`; cleanup однократный. Стенд: Ctrl-C (INT, передний план) → rc=130, дальше не пошёл; `kill` (TERM) → rc=143, дальше не пошёл; в обоих случаях `ad.servers` прежний, postgresql active, sink 0, очередь пуста. (INT фоновому заданию bash игнорирует по правилам bash — так и было в моём прошлом опыте р.1, отсюда «продолжение».)
- важно 2 — исправлено: ожидание БД до 90 с, повтор restore `ad.servers` ×3 с проверкой, `STAND NOT RESTORED` со списком того, что не вернулось, и код ≠ 0; в гейте — проверка «stand restored».
- 3 — выровнено с прежним шлюзом: `smtpd_helo_required` только при `smtp.helo_checks`; `reject_unknown_sender_domain` — в `smtpd_sender_restrictions`; `tls.log` → и `smtp_tls_loglevel`; процессы ≤ 100; подсказки говорят «не принимать… 450», не «отказ».
- 4 — исправлено: install пишет `/etc/mkmg/firewall-ports`, uninstall снимает только их; при лежащем firewalld — предупреждение.
- 5 — исправлено: строки заголовка режутся по `\n` с сохранением окончаний; тест сравнивает байты целиком.
- 6 — исправлено: SKELETON, CHANGELOG, PLAN §8, README.
- 7 — исправлено: причина «line breaks are not allowed» доходит до оператора; тест прежнего шлюза проверяет `tls.log`.

Тесты 77, ruff чисто; стенд 29/29.

---

## Раунд 3

Исполнитель: Cursor (проверяющий). Автор кода: Claude.
ТЗ: `docs/cursor/TASK-cursor-review-stage1b-round3.md`.
Предмет: коммит `12e4446` (`fix: этап 1b — исправления по проверке Cursor р.2`), `git log -1 --grep "р.2"`. `HEAD` = `12e4446`.
Время: 19.12.2026, 22:20 МСК.
Код не правился, коммит не делался, стенд не трогался. Дописана только эта секция.

### Команды и сырые числа

- `git show 12e4446 --stat`: **15** файлов, **242** insertions, **48** deletions. `git status` до отчёта: чисто.
- `tools\verify.ps1`: ruff «All checks passed»; pytest **77 passed**, 1 warning (`StarletteDeprecationWarning`), 4.34 с; `VERIFY: OK`. Совпало с ответом Claude (77).
- `"C:\Program Files\Git\bin\bash.exe" -n`: `install.sh` **0**, `uninstall.sh` **0**, `verify.sh` **0**.
- Локально (не стенд): дефолтный `render`: `smtpd_helo_required=no`, пустые helo/client/sender restrictions, inbound recipient без `permit_mynetworks`, `smtpd_tls_loglevel=0`, `smtp_tls_loglevel=0`. Включённые опции: `helo_required=yes`, `smtpd_sender_restrictions=permit_mynetworks, reject_unknown_sender_domain`, оба TLS loglevel **1**, maxproc **100**. `smtp.max_processes_in=101` отвергнут (`above the maximum 100`). `coerce` `\n`: текст `smtp.banner: line breaks are not allowed` (и так же `ad.bind_user`, `mail.relay_domains`). `add_header` CRLF: байты целиком `X-MKMG-ID: gw-y\nSubject: a\r\n\r\nX-MKMG-ID: body line\r\n`; LF: тело цело, подделка и свёртка сняты. Реестр **39** ключей, почтовых **33**.
- Счёт проверок `verify.sh`: в исходнике **25** вхождений `ok "`; при успехе цикл портов даёт **5** PASS, всего runtime **29**. Claude в ответе на р.2 пишет стенд **29/29**.
- Локальный bash (не стенд), макет с теми же trap, что в `verify.sh`:
  - обычный выход после явного `cleanup`: cleanup **1** раз, EXIT — `CLEANUP_SKIP`, rc **0**;
  - `kill -TERM`: скрипт не печатает `AFTER_SLEEP`, cleanup **1**, rc **143**;
  - `kill -INT` при job control (`set -m`, передний план): нет `AFTER_SLEEP`, cleanup **1**, rc **130**;
  - `kill -INT` фоновому заданию без job control: скрипт дошёл до `AFTER_SLEEP`, rc **0** (INT игнорируется — как писал Claude);
  - второй INT или TERM уже во время `cleanup`: restore дошёл до конца (`CLEANUP_FINISHED_RESTORE`), rc **130** / **143**;
  - INT при `cleanup`, который возвращает 1: печатается `STAND NOT RESTORED`, rc **130**;
  - макет «БД не отвечает»: `STAND NOT RESTORED`, FAIL, rc **1**.
  - `trap cleanup EXIT` + `exit 7`: при cleanup return 0 и при return 1 итоговый rc остаётся **7**.
- Навигация: `tools\graphify.ps1 query "verify.sh trap cleanup ad.servers"`; `query "postfix render_main helo sender tls.log"`; в конце `query "verify.sh trap cleanup EXIT INT TERM"`. `graphify.ps1 update .`: топология без изменений, граф **660** узлов, **981** рёбер.
- Стенд в этой проверке не открывался. 29/29 и обрыв Ctrl-C/`kill` — только ответ Claude в REVIEW.md, без SSH.

### Сверка находок раунда 2

| № | Статус | Где | Комментарий |
| --- | --- | --- | --- |
| важно 1 | **закрыта** | `verify.sh:59-62` | `trap cleanup EXIT`, `trap 'exit 130' INT`, `trap 'exit 143' TERM`. Локально TERM и INT с job control останавливают скрипт, cleanup один раз. INT фону без job control по-прежнему игнорируется bash — для ручного запуска на стенде нужен передний план. |
| важно 2 | **закрыта** | `verify.sh:30-57`, `:140` | Ожидание БД до 90 с; restore `ad.servers` до 3 раз с проверкой; при провале `STAND NOT RESTORED` и return 1; гейт: `cleanup && ok "stand restored"`. Макет «БД не отвечает» дал rc 1. Стенд Cursor не ронял. |
| 3 | **закрыта** | `postfix.py:131-145`, `:166-167`; `mail_defs.py:102-103`, `:130`, `:136`; `i18n.py:122-131` | HELO required только при `smtp.helo_checks`; sender domain в `smtpd_sender_restrictions`; `smtp_tls_loglevel`; процессы max 100; подсказки про 450. `reject_unknown_client` по-прежнему в client restrictions (в сути р.2 не требовали переноса). |
| 4 | **закрыта** | `install.sh:185`; `uninstall.sh:22-31` | Файл `/etc/mkmg/firewall-ports`; снимаются только перечисленные порты; при лежащем firewalld — предупреждение. `--reload` нет. Хвост `--purge` — мелочь 2. |
| 5 | **закрыта** | `filter.py:52-57`; `test_mail.py:299-302` | Разрез по `\n` с сохранением окончаний; тест сравнивает байты целиком. Локально CRLF совпал с ожидаемым. |
| 6 | **частично** | `PLAN.md:370-371`; `README.md:16-22`; `CHANGELOG.md:9`; `SKELETON.md:50`; `CHANGELOG.md:15`; `README.md:23` | PLAN §8, флаг `--open-firewall` и `postfix apply` в README, формулировка firewall в CHANGELOG — поправлены. Число проверок снова неверное: SKELETON «25», runtime **29**. CHANGELOG и handoff всё ещё **28/28**. README: закрывающие \`\`\` прилипли к строке `ad.secret`. |
| 7 | **закрыта** | `registry.py:46-47`; `test_mail.py:348`, `:362` | Причина `line breaks are not allowed` доходит до оператора; тест прежнего шлюза включает `tls_log` и сверяет оба loglevel. |

### `verify.sh`: trap, однократный cleanup, STAND NOT RESTORED

Порядок: сначала `trap cleanup EXIT`, затем INT/TERM с `exit`. Обработчик INT/TERM сам cleanup не вызывает — уборка на EXIT. Флаг `CLEANED` делает повторный вход пустым (`return 0`).

Локальный опыт совпал с заявкой Claude для TERM и для INT на переднем плане. Второй сигнал во время уборки в этом bash не оборвал restore: cleanup дописал `CLEANUP_FINISHED_RESTORE`.

`STAND NOT RESTORED` печатается, если PostgreSQL не ответила за 90 с или `ad.servers` после трёх попыток не равен исходному. Код cleanup тогда 1. На линейном конце гейта это FAIL. При обрыве INT/TERM код остаётся 130/143, текст всё равно уходит в stderr.

Однократность: явный `cleanup` в конце, затем EXIT видит `CLEANED=1` и выходит. Повторно стенд не трогает.

### Новые находки

#### критично

Нет. В `mkmg_in_recipient_restrictions` нет `permit_mynetworks`. Секретов и IP стенда в коде/тестах/install нет. `--reload` в install/uninstall нет. Потеря письма этим коммитом не задета: путь фильтра тот же, кроме склейки заголовка.

#### важно

Нет. Обрыв TERM / INT на переднем плане останавливает макет гейта и один раз запускает cleanup. Невозврат `ad.servers` / мёртвая БД дают `STAND NOT RESTORED` и ненулевой код.

#### мелочь

1. **Число проверок гейта в docs снова не сходится; README сломан; handoff не обновлён**  
   `docs/SKELETON.md:50`, `CHANGELOG.md:15`, `README.md:23`, `docs/handoff/CURRENT.md:18-20`  
   Суть: находка р.2 №6 закрыта не целиком. SKELETON пишет «25 проверок `ok`» — это число вхождений `ok "` в файле, без пяти портов цикла. Успешный прогон даёт **29** PASS (ответ Claude: 29/29). CHANGELOG и handoff держат 28/28 и «идёт р.2». В README закрытие блока установки стоит на той же строке, что `mkmg ad sync`.  
   Доказано: `grep -o 'ok "'` → 25; подсчёт runtime PASS → 29; чтение файлов.  
   Предлагаю: везде **29**; починить ограду README; обновить handoff после раунда.

2. **`uninstall.sh --purge` стирает учёт портов, если firewalld лежал**  
   `scripts/uninstall.sh:29-31`, `:45`  
   Суть: при лежащем firewalld скрипт предупреждает и оставляет `/etc/mkmg/firewall-ports`. С `--purge` следом удаляется `/etc/mkmg`, маркер пропадает, permanent 25/26 могут остаться открытыми без записи, что их открывал MK MG. Без `--purge` маркер сохраняется.  
   Доказано: чтение порядка шагов.  
   Предлагаю: при `--purge` и живых permanent-портах не удалять маркер либо не делать `--purge`, пока firewalld не снимет порты.

3. **Тест прежнего шлюза не фиксирует дефолт `smtpd_helo_required=no`**  
   `tests/test_mail.py:368-370`, `src/gw/mail/postfix.py:131`  
   Суть: при включённых helo_checks тест ждёт `yes`. Ветка `off` проверяет пустые restrictions, но не `smtpd_helo_required == "no"` и не `smtp_tls_loglevel == "0"`. Возврат «HELO required всегда» тесты не уронят. Локальный дефолтный render сейчас даёт `no`.  
   Доказано: чтение теста; локальный render.  
   Предлагаю: в `off` зафиксировать `helo_required` и оба TLS loglevel.

4. **Успех `cleanup` зависит от кода SQL, не только от списка problems**  
   `scripts/verify.sh:50-57`  
   Суть: если `problems` пуст, код функции — код последнего `psql`. Упавший DELETE без попадания в `problems` даст `cleanup` ≠ 0 и FAIL «stand NOT restored», хотя `STAND NOT RESTORED` не печатался. Линейный конец ещё отдельно проверяет «test rows removed». На INT отдельной проверки строк нет.  
   Доказано: чтение `cleanup`: после SQL нет `return 0`. Стенд Cursor не гонял. **Гипотеза**, что `psql` здесь падает на живой БД — не воспроизводилось.  
   Предлагаю: при пустом `problems` явно `return 0`; ошибку SQL добавить в список или в отдельную проверку.

### Итог раунда 3

Гейт зелёный: ruff чисто, **77** тестов. Мутаций в этом ТЗ не было.

Находки р.2: закрыты важно 1–2 и мелочи 3, 4, 5, 7; **6 частично**.

Открыто сейчас: **критично 0**, **важно 0**, **мелочь 4** (из них хвост р.2 №6 — мелочь 1). По PLAN.md §1.1 п. 5 открытых «критично» и «важно» нет.

✅ Проверено автоматически: `git show 12e4446 --stat` (15 файлов, 242+/48−); сверка находок р.2 №1–7 с кодом и docs; `tools/verify.ps1` (ruff OK, pytest 77 passed); `bash -n` install/uninstall/verify (0/0/0); локальный `render` дефолтов и включённых опций прежнего шлюза; `coerce` переводов строк и max processes 101; `add_header` CRLF/LF; локальный bash-опыт trap EXIT/INT/TERM, однократный cleanup, второй сигнал во время cleanup, `STAND NOT RESTORED`; подсчёт `ok` 25/29; `rg` `--reload`/`permit_mynetworks`/секретов; graphify query и `update .` (660/981); чтение verify/install/uninstall, postfix/filter/registry/mail_defs/i18n, тестов, PLAN §8, SKELETON, CHANGELOG, README, handoff.

👀 Требует ручной проверки: стенд Cursor не открывал — 29/29, Ctrl-C rc=130, `kill` rc=143 только из ответа Claude. На стенде глазами: `verify.sh` на переднем плане оборвать Ctrl-C и `kill` на шаге «AD недоступен» и на `stop postgresql` — остановился ли скрипт, вернулись ли `ad.servers` и postgresql, был ли `STAND NOT RESTORED` при искусственно неподнятой БД; `postconf smtpd_helo_required smtpd_sender_restrictions smtp_tls_loglevel` после apply; `uninstall` без `--purge` при лежащем firewalld.

---

## Ответ Claude на раунд 3 (19.12.2026 МСК)

1 — исправлено: README (закрытие блока), SKELETON и CHANGELOG — 29, handoff обновлён. 2 — `--purge` останавливается в самом начале, пока есть `/etc/mkmg/firewall-ports` (ничего не удаляет). 3 — тест фиксирует `smtpd_helo_required=no` и оба loglevel 0 по умолчанию. 4 — `psql -v ON_ERROR_STOP=1`, ошибка SQL → в `problems`, явный `return 0`. Тесты 77; стенд 29/29. Открытых критично/важно нет — этап влит в `main` по команде владельца («после проверки курсора мержи и пушь»).
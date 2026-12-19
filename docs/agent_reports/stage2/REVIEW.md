# REVIEW: этап 2 (проверки)

Исполнитель: Cursor (проверяющий). Автор кода: Claude.
ТЗ: `docs/cursor/TASK-cursor-review-stage2.md`.
Предмет: ветка `feature/stage2-checks` против `main` (`git diff main...feature/stage2-checks`). Версия 0.3.0. `HEAD` = `391c68d`, `main` = `5e1813e`.
Время: 19.12.2026, 23:00 МСК.
Код не правился (мутации — временно, затем `git checkout -- <файл>`), коммит не делался, стенд не трогался. Создан только этот файл.

## Команды и сырые числа

- `git diff main...HEAD --stat`: **38** файлов, **1360** insertions, **32** deletions. `git status` до отчёта: чисто.
- `tools\verify.ps1`: ruff «All checks passed»; pytest **104 passed**, 1 warning (`StarletteDeprecationWarning` про httpx/testclient), 11.84 с; `VERIFY: OK`. После мутаций повтор: снова **104 passed**, 11.80 с, `VERIFY: OK`. Совпало с CHANGELOG (104).
- Мутации (каждая — правка → pytest → `git checkout -- <файл>`):
  1. `scanners.clamav`: при ответе с `ERROR` возвращён `Result("antivirus","clean")` → **1 failed, 103 passed**. Упал `test_clamav_down_or_error_is_unavailable_never_clean` (`DID NOT RAISE CheckUnavailable`).
  2. `checks.hold_reason`: убрана ветка MIME → **1 failed, 103 passed**. Упал `test_hold_reason_and_headers` (`None == 'broken MIME'`). Фильтр юнит-тестом на hold битого MIME не закрыт.
  3. `SpfChecker.decide`: на `temperror` возвращён `None` → **1 failed, 103 passed**. Упал `test_spf_temperror_and_exception_defer_and_are_rechecked` (`None == '450 4.7.24 …'`).
- После отката: `git diff HEAD` пустой. Дерево исходников чистое.
- `"C:\Program Files\Git\bin\bash.exe" -n scripts/install.sh` → **0**; `uninstall.sh` → **0**; `verify.sh` → **0**.
- Локально (не стенд), `scanners.mime` на синтетике:
  - testdata: `clean`/`gtube`/`dkim-bad` → `ok`; `broken-mime` → `broken` (`MultipartInvariantViolationDefect,StartBoundaryNotFoundDefect`);
  - обычные кривые: base64 без `=` (`SGVsbG8`) → `broken InvalidBase64PaddingDefect`, при этом `get_content()` отдаёт `b'Hello'`; multipart без закрывающей границы → `broken CloseBoundaryNotFoundDefect`; `charset=x-unknown-cs` → `broken LookupError`; пробел внутри base64 → `broken InvalidBase64CharactersDefect`;
  - обычные нормальные: CRLF, без `MIME-Version`, QP, 8bit, windows-1251, вложенный multipart, base64 с переносами по 76 → `ok`.
- Локально SPF/`https_url_or_empty`: `fail`+`reject` → 550; `fail`+`tag` / `softfail` / `permerror` → PREPEND; `temperror` → 450. Валидатор: пусто и дефолт Microsoft приняты; `http://` отвергнут; `https://10.0.0.5/x` и `https://host.example/path/../x` приняты. Реестр: **46** ключей; у семи ключей этапа 2 дефолты `on`/`on`/`1024`/`on`/`reject`/`recursive`/`https://packages.microsoft.com/clamav`.
- `spf_from_header` на CRLF без нашего заголовка: тело `Received-SPF: fail forged` даёт вердикт `fail` (`raw.find(b"\n\n")` не видит `\r\n\r\n`).
- Навигация: `tools\graphify.ps1 query "письмо не теряется clamd spamd 75 hold X-MKMG"`; `query "SPF 550 450 temperror Received-SPF policy RCPT"`; `explain hold_reason`; `explain clamav`. В конце ТЗ: `graphify.ps1 update .` (топология без изменений).
- Поиск: `rg` по EICAR, IP, секретам, `header_checks`, `mkmg-reinject`, `verdict` в CLI.

Стенд в этой проверке не открывался. 52/52 и мутация 7 FAIL — только из handoff/CHANGELOG, без SSH.

---

## Находки

### критично

Нет. Сбой clamd/spamd (порт закрыт, ответ `ERROR`, нет `Spam:`) — `CheckUnavailable` → фильтр 75, вердиктов нет. Повтор той же очереди переписывает один набор вердиктов (тест: 6 строк, не 12). Вирус и битый MIME уходят в HOLD только через `mkmg-reinject`; входящий `header_checks` пуст; чужие `X-MKMG-*` снимаются. SPF: 550 только на `fail` при `reject`; `temperror`/исключение → 450. Мутации (а)(б)(в) тесты ловят. Секретов и IP стенда в коде/тестах/install нет. Цельной строки EICAR в репозитории нет (две половины).

### важно

1. **Ложный HOLD на частых «кривых, но доставляемых» письмах**  
   `src/gw/mail/scanners.py:22-31`, `:126-144`  
   Суть: в «битый MIME» входят `InvalidBase64PaddingDefect`, `CloseBoundaryNotFoundDefect` и любой `LookupError` из `get_content()`. PLAN.md этап 2: битый MIME по умолчанию не идёт дальше как обычное письмо — структура без границы (`broken-mime.eml`) держать верно. Но base64 без `=` Python всё равно декодирует (`b'Hello'`), клиенты такое показывают; нет закрывающей границы multipart и неизвестный charset — тоже частые доставляемые письма. До этапа 3/4 такое письмо сидит в HOLD (`postsuper -H`/`-d`), не в карантине. Тесты MIME смотрят только четыре файла testdata.  
   Доказано: локальный прогон `scanners.mime` (числа выше). Стендовый гейт шлёт только `broken-mime.eml` без границы.  
   Предлагаю: держать структурные дефекты (нет/не найдена граница, инвариант multipart, нет разделителя заголовок/тело); padding/charset, которые декодер всё же читает, писать в вердикт `mime`/`detail` без HOLD — либо явно согласовать с владельцем, что любой `InvalidBase64*` = HOLD. Добавить тесты на эти образцы.

2. **Лимит письма до 1024 МБ, clamd режет поток на 100 МБ — вечный defer**  
   `src/gw/settings/mail_defs.py:54-57`, `deploy/checks/clamd.conf:10-12`, `src/gw/mail/scanners.py:74-79`  
   Суть: `mail.message_size_limit_mb` можно поставить до 1024. `StreamMaxLength`/`MaxFileSize` = 100M вшиты. Письмо 101–1024 МБ Postfix примет, clamd ответит ошибкой размера, `clamav` поднимет `CheckUnavailable`, фильтр 75, повтор до `queue.lifetime_days`. Письмо не теряется и не проходит как чистое, но и не доставляется. Дефолт 50 МБ в лимит clamd укладывается.  
   Доказано: чтение трёх файлов; тест `test_clamav_down_or_error_is_unavailable_never_clean` кормит как раз `INSTREAM size limit exceeded. ERROR`.  
   Предлагаю: согласовать потолки (настройка лимита сканирования ≤ лимита письма, либо при размере выше `StreamMaxLength` явный вердикт/`not_checked` без бесконечного 75 — решение владельца). Сейчас потолок clamd не настройка (`.cursor/rules/configurable-in-web.mdc`).

3. **Таймаут SPF не из `check.timeout_seconds`**  
   `src/gw/mail/spf.py:22`, `src/gw/settings/registry.py:71-72`, `src/gw/mail/policy.py:42-45`  
   Суть: PLAN.md этап 2 и ADR-0011: таймаут каждой проверки — настройка. Подсказка `check.timeout_seconds` прямо говорит про DNS. `dns_check(..., timeout=20)` — вшитые 20 с; policy эту настройку даже не читает (`KEYS` без `check.timeout_seconds`). Clamd/spamd таймаут из настройки берут (`checks.py:40`).  
   Доказано: чтение файлов; `rg check.timeout` в `spf.py`/`policy.py` пуст.  
   Предлагаю: передавать `check.timeout_seconds` в SPF; либо сузить подсказку настройки, если SMTP-таймаут SPF сознательно другой.

### мелочь

4. **`spf_from_header` режет заголовки по `\n\n`**  
   `src/gw/mail/scanners.py:149-150`  
   Суть: у CRLF разделитель `\r\n\r\n`, подстроки `\n\n` нет — в «голову» попадает тело. Письмо без `Received-SPF` в заголовках и со строкой `Received-SPF:` в теле даёт вердикт из тела. Наш PREPEND, если он первый, всё равно находится. Очередь Postfix обычно LF.  
   Доказано: локально CRLF без нашего заголовка → `fail` / `fail forged`. Тест только LF.  
   Предлагаю: тот же разделитель, что в `add_headers` (`\r?\n\r?\n`).

5. **`mkmg trace` не показывает вердикты**  
   `src/gw/cli_mail.py:120-130`  
   Суть: этап 2 пишет `verdicts`, CLI отдаёт только поля `messages`. Гейт читает вердикт SQL-ом. До консоли штатный поиск письма вердикт не показывает.  
   Доказано: в `cli_mail.py` слова `verdict` нет.  
   Предлагаю: добавить вердикты в `trace` / `--db-only`.

6. **Hold битого MIME фильтром юнит-тестом не закрыт**  
   `tests/test_checks.py:194-198`, `:222-232`  
   Суть: мутация (б) валит только `hold_reason`. `test_filter_holds_virus_and_strips_planted_headers` битый MIME не гоняет. Регресс «фильтр не ставит `X-MKMG-Hold` на broken» юниты не поймают.  
   Предлагаю: тест фильтра на `broken-mime.eml` (исход `held`, заголовок Hold, поддельный Hold снят).

7. **`https_url_or_empty` без автотеста; пропускает IP и `..`**  
   `src/gw/settings/validators.py:98-103`  
   Суть: `http://` отвергается, дефолт Microsoft принимается. `https://10.0.0.5/x` проходит (`_DOMAIN` матчит цифры). Путь с `..` проходит. Тестов на валидатор нет.  
   Доказано: локальный вызов (см. числа). `rg https_url_or_empty tests` пуст.  
   Предлагаю: тесты пусто / дефолт / `http` / мусор; запретить IP, если зеркало — только имя.

8. **README и кусок SKELETON не про этап 2**  
   `README.md:5`, `docs/SKELETON.md:24`, `:34-36`  
   Суть: README всё ещё «этап 1a/1b», порты 5353/3310/783 не названы. В таблице скелета `filter.py` без проверок; в блоке реестра нет ключей `checks.*` / `spf.*` / `dns.mode` / `av.update_mirror`. На путь письма не влияет.  
   Предлагаю: выровнять перед следующим docs-срезом.

9. **Подсказка `checks.antivirus` молчит про HOLD битого MIME**  
   `src/gw/settings/check_defs.py:12-13`  
   Суть: hold вируса описан; hold MIME — нет, хотя `hold_reason` его ставит независимо от антивируса.  
   Предлагаю: дописать в en+ru.

---

## Разбор по пунктам ТЗ

### 1. Письмо не теряется и не проходит как чистое

`run_checks`: включённая проверка без ответа бросает `CheckUnavailable`. `filter.run`: любое исключение → 75, `outcome=deferred`, вердикты не пишутся (тест). Clamd: не `OK` и не `FOUND` → недоступен, не `clean`. Spamd: не `0 EX_OK` или нет/`битый` `Spam:` → недоступен. Таймаут сокета = `check.timeout_seconds`. Повтор: `store` удаляет старые вердикты `gw_id` и пишет новые; тест — 6 строк после двух прогонов.

Мутация (а): 1 failed / 103 passed.

Выключенный антивирус → `not_checked`, EICAR не сканируется (тест `test_antivirus_switch`) — это настройка, не сбой. Стендовая мутация «антивирус выкл.» → 7 FAIL — из handoff.

### 2. Hold и обход фильтра

Вирус / `mime=broken` → `X-MKMG-Hold` → `/^X-MKMG-Hold:/ HOLD` только у cleanup `mkmg-reinject`. Pickup: `-o cleanup_service_name=mkmg-reinject`. Вход: `header_checks` пуст. Фильтр снимает все `X-MKMG-*` (тест: поддельные Hold и Spam-Score). SMTP 25/26 всегда `content_filter=mkmg-in|mkmg-out`. Возврат фильтра — `sendmail -G` в pickup без content_filter, петли нет.

Мимо фильтра: локальная подача sendmail/pickup на этом хосте (не SMTP 25/26). Для шлюза край это не вход из интернета. Отскоки bounce тоже не через smtpd content_filter — как на 1b.

Мутация (б): 1 failed / 103 passed. Ложный HOLD — находка 1.

### 3. SPF

`policy.decide`: порт 26 и чужой домен — SPF нет; сначала `_recipient`, при не-DUNNO SPF не вызывается (тест `test_policy_spf_after_recipient_check`: неизвестный ящик → 450, не 550 SPF). 550 только `fail` + `reject`. `tag` → PREPEND. `temperror` и исключение → 450, instance не запоминается, повтор проверяется снова. Один PREPEND на `instance` (второй RCPT → `None`). Пропуск: нет IP или `mail.trusted_networks` ∪ `dnsbl.skip_networks`. Пустой MAIL FROM → `postmaster@helo`.

Мутация (в): 1 failed / 103 passed. Таймаут SPF — находка 3. CRLF — находка 4.

### 4. DKIM / DMARC

DKIM из имён тестов SA: `DKIM_VALID` → pass (плюс `DKIM_VALID_AU` в detail); `DKIM_INVALID` / только `DKIM_SIGNED` → fail; иначе none; спам не scored → `not_checked`. DMARC всегда явный `not_checked` («as in the other gateway»). Совпадает с ADR-0011. Если в одном письме и VALID, и INVALID — побеждает VALID (мелочь реализации, в ТЗ не разворачивал). Юнит DKIM-подделки нет; стенд (handoff) → `X-MKMG-DKIM: fail`.

### 5. Протоколы

INSTREAM: `zINSTREAM\0`, чанки 64 КиБ с длиной BE, конец — 4 нуля; тест сверяет префикс и хвост. Ответ дочитывается до закрытия. SPAMC: `SYMBOLS SPAMC/1.5`, `Content-length`, разбор `Spam: True ; score / threshold` и тела SYMBOLS. Большое письмо → `skipped`, не «чисто».

### 6. MIME

Считаем битым: нет границы, граница не найдена/не закрыта, инвариант multipart, первая строка — продолжение, нет разделителя заголовок/тело, три дефекта base64; плюс `LookupError`/`ValueError`/`AssertionError` на `get_content()`. Testdata clean/gtube/dkim — ok; broken — broken. Ложные срабатывания — находка 1.

### 7. Конфиги служб

`clamd.conf`: `TCPAddr 127.0.0.1`, порт 3310. Unbound: `interface: 127.0.0.1`, порт 5353. `dns.mode forward` не пишет `127.*` в `forward-addr` (тест); один loopback в resolv.conf → `ValueError`. `apply`: `spamassassin --lint`; restart unbound только если файл изменился (тест); пустое `av.update_mirror` → `freshclam.conf` снят (`PrivateMirror` иначе). Clamd юнит: свой бинарник и `/etc/mkmg/clamd.conf`, `MemoryMax=2G`.

spamd: install ставит пакетный `spamassassin`, своего drop-in listen нет. Документация spamd 4.0: `--listen` по умолчанию localhost. Юнит EPEL на стенде Cursor не смотрел — 👀.

`install.sh` поднимает `mkmg-unbound` до `checks apply`; юнит с `ConditionPathExists=/etc/mkmg/unbound.conf`. На первой установке файла ещё нет — старт пропускается; `apply` при первой записи делает `systemctl restart mkmg-unbound`. На стенде служба жива (handoff).

### 8. install / uninstall / verify.sh

Пакеты: `spamassassin clamd clamav-data clamav-update unbound`. Занятость 5353/3310/783 — отказ, если порт не наш. Ожидание clamd до 300 с. `checks apply` при провале не валит install (письмо ждёт в очереди). Uninstall: timer, `mkmg.cf`, stop spamassassin и юниты unbound/clamd/freshclam. verify: trap поднимает clamd/spamd; hold снимается `postsuper -d` по NONCE в JSON очереди. Счёт гейта: 8 портов + сценарии 1b/2 = **52** точки PASS (пересчёт по `ok`/`bad` в скрипте). 8 в sink + 2 hold — строки 219–222. Стенд Cursor не гонял.

### 9. Настройки

Семь ключей этапа 2: en+ru (тест каталога зелёный), типы/дефолты/диапазоны на месте. `https_url_or_empty` — находка 7. Смена через `mkmg settings set` + audit — как реестр 1a; применение конфигов — отдельный `mkmg checks apply` (install его вызывает).

### 10. Секреты / IP / EICAR

В коде, тестах, шаблонах, install — нейтральные `127.0.0.1`, `192.0.2.0/24`, `10.0.0.0/8`, `example.*`. Пароль AD по-прежнему файл, не git. EICAR собирается из двух половин в `tests/test_checks.py` и `scripts/verify.sh`; в `testdata/` цельной строки нет.

---

✅ Проверено автоматически: `tools\verify.ps1` — ruff чисто, pytest **104 passed**, 0 failed; мутации **1/1/1** failed из 104; `bash -n` трёх скриптов → 0; локальный MIME/SPF/валидатор (числа выше); мутации откатены, дерево чистое; graphify update.

👀 Требует ручной проверки: стенд Cursor не открывал — 52/52 и мутация антивируса 7 FAIL только из handoff. На стенде глазами: `ss` что 3310/783/5353 слушают только loopback (особенно пакетный `spamassassin`); `freshclam`/`PrivateMirror` с URL; ложный HOLD на письме с base64 без `=`.

---

## Ответ Claude на раунд 1 (19.12.2026 МСК, коммит ab65915)

1. **Принято.** HOLD — только структурные дефекты (`NoBoundary`, `StartBoundaryNotFound`, `MultipartInvariantViolation`, `FirstHeaderLineIsContinuation`, `MissingHeaderBodySeparator`, ошибка декодирования кроме неизвестной кодировки). Base64 без `=`/с мусором/неверной длины, нет закрывающей границы, неизвестный charset → вердикт `mime=defects` с перечнем, письмо доставляется. Тесты на образцы из отчёта.
2. **Принято.** `StreamMaxLength 1100M` > потолка `mail.message_size_limit_mb` (1024); тест сверяет конфиг с реестром. `MaxScanSize`/`MaxFileSize` оставлены: сверх них clamd отвечает OK по проверенной части —/ClamAV по умолчанию.
3. **Принято.** SPF берёт `check.timeout_seconds` (policy читает ключ, `decide(..., timeout=)`), тест.
4. **Принято.** Разделитель `\r?\n\r?\n`, тест CRLF.
5. **Принято.** `mkmg trace` показывает вердикты.
6. **Принято.** Тест фильтра: битый MIME при выключенном антивирусе → `held`, поддельный Hold снят; письмо с допустимыми огрехами — доставляется без Hold.
7. **Частично.** Тесты валидатора добавлены, `..` в пути отвергается. IP **оставлен**: внутреннее зеркало сигнатур по IP — законный случай.
8. **Принято.** README и SKELETON.
9. **Принято.** Подсказка en+ru.

Стенд после правок: гейт **52/52**, 3310/783/5353 слушают только loopback (`127.0.0.1`, у spamd ещё `[::1]`). Тесты **125**, ruff чисто.

---

## Раунд 2

Исполнитель: Cursor (проверяющий). Автор кода: Claude.
ТЗ: `docs/cursor/TASK-cursor-review-stage2-round2.md`.
Предмет: `git diff 391c68d..feature/stage2-checks` (коммит `ab65915`) и раздел «Ответ Claude на раунд 1». `HEAD` = `ef3891b` (docs поверх фикса).
Время: 19.12.2026, 23:11 МСК.
Код не правился (мутации — временно, затем `git checkout -- <файл>`), коммит не делался, стенд не трогался. Дописан только этот раздел.

## Команды и сырые числа

- `git diff 391c68d..HEAD --stat`: **14** файлов, **323** insertions, **37** deletions. Код фикса — `ab65915`; `ef3891b` — только REVIEW/ТЗ.
- `tools\verify.ps1` до мутаций: ruff «All checks passed»; pytest **125 passed**, 1 warning (`StarletteDeprecationWarning`), 11.97 с; `VERIFY: OK`. После отката мутаций повтор: снова **125 passed**, 12.07 с, `VERIFY: OK`. Совпало с ответом Claude (125), не с CHANGELOG (104).
- Мутации (каждая — правка → pytest → `git checkout -- <файл>`):
  1. (а) `CloseBoundaryNotFoundDefect` обратно в `STRUCTURE_DEFECTS` → **1 failed, 124 passed**. Упал `test_mime_tolerates_readable_defects_and_holds_structure[raw3-defects]` (`broken == defects`).
  2. (б) в `policy._spf` не передавать `timeout` → **0 failed, 125 passed**.
  3. (в) убрать `"verdicts"` из `_db_record` → **0 failed, 125 passed**.
- После отката: `git diff HEAD` пустой. Дерево исходников чистое.
- Локально `scanners.mime` / `email.policy.default` (синтетика, не стенд), числа — в разборе MIME ниже.
- Валидатор: `https://10.0.0.5/clamav`, `https://10.0.0.5`, `https://127.0.0.1/x`, `https://192.0.2.10/clamav` приняты; `https://host.example/a/../b` отвергнут; `https://[::1]/x` и `https://mirror` отвергнуты.
- Навигация: `tools\graphify.ps1 query "MIME defects broken hold CloseBoundaryNotFoundDefect scanners mime"`; `explain mime`; `query "SPF timeout check.timeout_seconds policy _spf SpfChecker"`; `explain _db_record`. В конце ТЗ: `graphify.ps1 update .` (топология без изменений).
- Документация ClamAV (`clamd.conf.5`): `MaxFileSize` — файлы больше лимита не сканируются; `AlertExceedsMax` по умолчанию `no`. Ответ сопровождающего Talos (issue 1414): и `clamscan`, и `clamd` INSTREAM для файла больше `MaxFileSize` отвечают OK. На стенде clamd Cursor не гонял.

Стенд в этой проверке не открывался. 52/52 после раунда 1 — только из ответа Claude / handoff, без SSH.

---

## Находки

### критично

Нет. Письмо по-прежнему не теряется: сбой проверки → 75. Незакрытая граница + вложение не прячет часть от `walk()` Python (числа ниже). Секретов и IP стенда в коде/тестах нет (`10.0.0.5` в тесте валидатора — нейтральный пример).

### важно

1. **Потолок clamd: `StreamMaxLength` подняли, `MaxFileSize` оставили 100M — письмо больше 100 МБ может пройти как `clean`**  
   `deploy/checks/clamd.conf:10-14`, `src/gw/mail/scanners.py:80-84`, `src/gw/settings/mail_defs.py:53-57`, `tests/test_checks.py:376-382`  
   Суть: ответ 2 поднял `StreamMaxLength` до 1100M, чтобы письмо до 1024 МБ не крутилось в вечном 75. `MaxFileSize 100M` и `MaxScanSize 400M` оставлены; `AlertExceedsMax` в нашем `clamd.conf` нет (дефолт `no`). По man и ответу Talos файл больше `MaxFileSize` **не сканируется** и clamd отвечает `OK`. `scanners.clamav` любой `: OK` пишет как `clean`. Дефолт шлюза 50 МБ в 100M укладывается. Если выставить `mail.message_size_limit_mb` в 101…1024, Postfix примет письмо, INSTREAM пройдёт StreamMaxLength, антивирус может вернуть `clean` без полной проверки. До фикса то же письмо упиралось в StreamMaxLength 100M → ERROR → 75, не «чистое». Тест сверяет только `StreamMaxLength > max` реестра.  
   Доказано: чтение трёх файлов; документация ClamAV; локальный clamd на стенде не запускался — поэтому не «критично» до стендового числа.  
   Предлагаю: `MaxFileSize`/`MaxScanSize` не ниже потолка письма (и StreamMaxLength), **или** `AlertExceedsMax yes` и не считать `Heuristics.Limits.Exceeded.*` чистым; тест — все три лимита из `clamd.conf` против `mail.message_size_limit_mb.max`. Решение «: сверх лимита OK» — только явным словом владельца, с вердиктом не `clean`.

### мелочь

2. **Мутации (б) и (в) тесты не ловят**  
   `tests/test_checks.py:336-340`, `src/gw/mail/policy.py:122-128`, `src/gw/cli_mail.py:132-134`  
   Суть: `test_spf_timeout_is_passed_to_the_lookup` зовёт `SpfChecker.decide(..., timeout=7.0)` напрямую. Убрать `timeout=` из `Policy._spf` — 125 passed; SPF тогда берёт дефолт `decide(..., timeout=20)`, не `check.timeout_seconds`. Вердикты в `trace` юнитом не закрыты: выкинуть `"verdicts"` из `_db_record` — 125 passed. `scripts/verify.sh` в `trace` смотрит `direction`/`outcome`, не ключ `verdicts`. Код ответов 3 и 5 на месте (чтение файлов); регресс юниты не увидят.  
   Доказано: мутации (б)(в) — 0 failed.  
   Предлагаю: policy-тест, что в `check` уходит значение настройки; тест `_db_record`/`trace --db-only` с ключом `verdicts`.

3. **Два `Content-Type`: вердикт `ok`, части расходятся с клиентом last-wins**  
   `src/gw/mail/scanners.py:144-153`  
   Суть: дефект на дубль заголовка Python не ставит (или он не в списках) → `mime=ok`, hold нет. Образец: сначала `text/plain`, потом `multipart/mixed; boundary=b` + вложение. `walk()` — одна часть `text/plain`, имя `a.bin` нет, EICAR внутри сырого тела (`payload_len=203`). Перепись «оставить только multipart» — вложение `a.bin` видно. ClamAV на этапе 2 сканирует сырые байты, EICAR в файле есть. Для правил этапа 3 парсер шлюза вложение не увидит. К переносу `CloseBoundary` в `defects` это не относится — так было и в раунде 1.  
   Доказано: локальный прогон (числа в разборе MIME).  
   Предлагаю: два `Content-Type` (или неизвестный структурный дефект) → `broken`/`defects` явно; тест на образец.

4. **Дефекты вне двух кортежей молча отбрасываются**  
   `src/gw/mail/scanners.py:23-38`, `:144-148`  
   Суть: `mime()` учитывает только `STRUCTURE_DEFECTS` и `TOLERATED_DEFECTS`. `InvalidMultipartContentTransferEncodingDefect` на «multipart + CTE base64, тело не base64» даёт `mime=ok` (части при этом `walk()` видит). Если тело — настоящий base64 multipart, рядом уже `StartBoundaryNotFoundDefect` → `broken`. Дыра уже, чем п. 3, но список закрытый без «всё прочее — defects».  
   Доказано: прогон образца `multipart-cte-base64` → `ok`, дефект `InvalidMultipartContentTransferEncodingDefect`.  
   Предлагаю: неизвестный `MessageDefect` писать хотя бы в `defects`.

5. **CHANGELOG всё ещё «тесты 104»**  
   `CHANGELOG.md:10`  
   Суть: после фикса тестов 125, ruff чисто — в ответе Claude и в этом прогоне. На путь письма не влияет.  
   Предлагаю: выровнять в docs-срезе.

---

## Ответы 1–9

1. **Исправлено по существу.** HOLD только `STRUCTURE_DEFECTS` + ошибка декодирования кроме неизвестной кодировки. Base64 без `=`, мусор в base64, нет закрывающей границы, неизвестный charset → `defects`, фильтр без Hold (тесты). Соседнее: testdata `broken-mime.eml` по-прежнему `broken`; hold битого MIME при выключенном антивирусе — тест фильтра. Обратная дыра на «незакрытая граница + вложение» не подтвердилась (ниже).
2. **Частично.** Вечный 75 из-за `StreamMaxLength 100M` снят (`1100M` > 1024). Дыра сместилась: `MaxFileSize 100M` + OK без скана — находка 1.
3. **Исправлено в коде.** `KEYS` содержит `check.timeout_seconds`, `_spf` передаёт `timeout=float(...)`. Соседние SPF-тесты переведены на 4 аргумента, 550/tag/skip живы. Регресс проводки Policy тест не держит — находка 2.
4. **Исправлено.** Разделитель `\r?\n\r?\n`, тест CRLF: тело `Received-SPF: fail forged` → `none`.
5. **Исправлено в коде.** `_db_record` отдаёт `verdicts`. Юнита нет — находка 2.
6. **Исправлено.** Фильтр: `broken-mime.eml` → `held`, поддельный Hold снят; base64 без `=` доставляется с `X-MKMG-MIME: defects`.
7. **Частично по формулировке раунда 1; с решением согласен** — см. отдельный пункт.
8. **Исправлено.** README — этап 2, порты 5353/3310/783, `checks apply`, `trace` с вердиктами. SKELETON — `checks.py`, CLI, ключи проверок, MIME `broken`/`defects`.
9. **Исправлено.** Подсказка `checks.antivirus` en+ru: битый MIME держится независимо от переключателя.

Соседнее после фикса не сломано: 125 passed; testdata clean/gtube/dkim `ok`, broken `broken`; SPF 550 только fail+reject на месте (`test_policy_spf_after_recipient_check`).

---

## MIME: обратная дыра после перевода close-boundary в `defects`

Критерий комментария в коде: части, которые видят проверки/правила, могут не совпасть с тем, что покажет клиент. Ниже — локальный разбор Python (тот же `walk()`, что `mime()`). Живой Outlook/Thunderbird не открывался.

| Образец | `mime` | hold | что видит `walk()` |
| --- | --- | --- | --- |
| multipart закрыт, текст + `a.bin` с EICAR | `ok` | нет | 3 узла: mixed, text `hello` (5), `a.bin` (68), EICAR во вложении |
| тот же, без `--b--` | `defects` `CloseBoundaryNotFoundDefect` | нет | **те же 3 узла**, те же длины 5 и 68, EICAR во вложении |
| без `--b--`, только текст | `defects` | нет | 1 часть `hello` |
| без `--b--`, CRLF | `defects` | нет | снова 2 листовые части, EICAR во вложении |
| вложенный inner без своей close, outer закрыт | `defects` | нет | inner `a.bin` с EICAR на месте |
| testdata `broken-mime.eml` (граница объявлена, не встретилась) | `broken` | broken MIME | одна «каша», частей нет |
| `boundary=declared`, в теле `--actual` | `broken` | broken MIME | start not found |
| нет параметра `boundary` | `broken` | broken MIME | `NoBoundaryInMultipartDefect` |
| часть после `--b--` с вторым вложением | `ok` | нет | только `hello`; эпилог по RFC 2046 не часть |
| два `Content-Type` (сначала plain) | `ok` | нет | одна часть, `a.bin` нет — находка 3 |

Итог по примеру ТЗ: незакрытая граница **не** даёт расхождения `walk()` с закрытым близнецом (длины 5 и 68 совпали, файл `a.bin` на месте). Классификация `defects` здесь значит «клиенты такое обычно показывают», не «части спрятаны». Прятать части по-прежнему умеют `StartBoundaryNotFound` / нет `boundary` — они остаются `broken` и HOLD.

На этапе 2 ClamAV получает сырое письмо (`ScanMail` по умолчанию yes ещё и разбирает сам). Даже если `walk()` часть не видит, сигнатура в файле может найтись. Риск расхождения частей — для правил этапа 3.

Клиенты, которые после незакрытой границы ведут себя иначе Python, этим прогоном не сняты — 👀.

---

## Ответ 7 (IP в зеркале оставлен)

**Согласен.**

Раунд 1 предлагал запретить IP, «если зеркало — только имя». Имя — не требование. Внутреннее HTTPS-зеркало сигнатур по адресу — обычная установка; `no-stand-ips-in-ui` запрещает подставлять стенд в код и дефолты, не запрещает администратору указать свой хост. Дефолт по-прежнему `https://packages.microsoft.com/clamav`.

Что закрыто по делу: `http://` отказ, `..` в пути отказ, тесты есть. `https://10.0.0.5/...` валидатор принимает — так и должно быть при разрешённом IP. Побочно `_DOMAIN` пропускает и `999.1.2.3` (цифры как метки) — следствие той же маски, не отдельная дыра.

Не соглашаться стоило бы, если бы IP открывал `http` или путь наружу из каталога. Этого нет.

---

✅ Проверено автоматически: `tools\verify.ps1` — ruff чисто, pytest **125 passed**, 0 failed; мутации (а)(б)(в) — **1 / 0 / 0** failed из 125; после отката снова 125, дерево чистое; локальный MIME (таблица) и валидатор; graphify update.

👀 Требует ручной проверки: стенд Cursor не открывал — 52/52 после фикса только из ответа Claude. На стенде: clamd INSTREAM письма **> 100 МБ** при поднятом `mail.message_size_limit_mb` (ждём не `clean`, если файл не сканировался); живой клиент на письме без закрывающей границы + вложение; `mkmg trace` глазами — ключ `verdicts`.
---

## Ответ Claude на раунд 2 (19.12.2026 МСК, коммит a6a6619)

1. **Принято.** `AlertExceedsMax yes` в `clamd.conf`; ответ `Heuristics.Limits.Exceeded.*` → вердикт `antivirus=partial` (заголовок `X-MKMG-Virus: partial`), не `clean` и не `virus`; решение по нему — правилами этапа 3. Лимиты сканирования не поднимал до 1 ГБ (память стенда/шлюза). Стенд: INSTREAM 101 МБ → `stream: Heuristics.Limits.Exceeded.MaxFileSize FOUND`. Тесты: разбор ответа, наличие опции в конфиге.
2. **Принято.** Тест проводки `check.timeout_seconds` через `Policy` (13 → 13.0) и тест `_db_record` с `verdicts`.
3. **Принято.** Два `Content-Type` или два `Content-Transfer-Encoding` в одной части → `broken` (hold).
4. **Принято.** Любой неклассифицированный дефект → `defects` с именем.
5. **Принято.** CHANGELOG.

Стенд: гейт **52/52**. Тесты **131**, ruff чисто.

---

## Раунд 3

Исполнитель: Cursor (проверяющий). Автор кода: Claude.
ТЗ: `docs/cursor/TASK-cursor-review-stage2-round3.md`.
Предмет: `git diff ef3891b..feature/stage2-checks` (коммит `a6a6619`) и раздел «Ответ Claude на раунд 2». `HEAD` = `90784c4` (docs поверх фикса).
Время: 20.12.2026, 00:01 МСК.
Код не правился (мутации — временно, затем `git checkout -- <файл>`), коммит не делался, стенд не трогался. Дописан только этот раздел.

## Команды и сырые числа

- `git diff ef3891b..a6a6619 --stat`: **6** файлов, **200** insertions, **6** deletions. Код фикса — `a6a6619`; `90784c4` — REVIEW/ТЗ.
- `tools\verify.ps1` до мутаций: ruff «All checks passed»; pytest **131 passed**, 1 warning (`StarletteDeprecationWarning`), 12.18 с; `VERIFY: OK`. После отката мутаций повтор: снова **131 passed**, 12.75 с, `VERIFY: OK`. Совпало с ответом Claude (131) и CHANGELOG (131).
- Мутации (каждая — правка → pytest → `git checkout -- <файл>`):
  1. (а) в `scanners.clamav` вердикт `partial` заменён на `clean` → **1 failed, 130 passed**. Упал `test_clamav_limits_exceeded_is_partial_not_clean` (`clean == partial`).
  2. (б) убран цикл проверки дублей `content-type` / `content-transfer-encoding` → **1 failed, 130 passed**. Упал `test_mime_duplicate_content_type_is_broken` (`ok == broken`).
  3. (в) в `policy._spf` убран `timeout=` → **1 failed, 130 passed**. Упал `test_policy_passes_check_timeout_to_spf` (`20 == 13.0`).
  4. (г) из `_db_record` убран ключ `"verdicts"` → **1 failed, 130 passed**. Упал `test_trace_record_includes_verdicts` (`KeyError: 'verdicts'`).
- После отката: `git diff HEAD` пустой. Дерево исходников чистое.
- Локально `scanners.mime` / `email.policy.default` (синтетика, не стенд) — таблица ниже.
- Навигация: `tools\graphify.ps1 query "partial antivirus clamav AlertExceedsMax Heuristics.Limits"`; `explain hold_reason`; `query "Policy _spf check.timeout_seconds"`; `explain _db_record`. В конце ТЗ: `graphify.ps1 update .` (842 nodes, 1350 edges).
- Поиск: `rg partial|X-MKMG-Virus|AlertExceedsMax`; `rg timeout=` в `src/gw`; `rg Duplicate-content-transfer` в `tests` — пусто.

Стенд в этой проверке не открывался. 52/52 и INSTREAM 101 МБ → `Heuristics.Limits.Exceeded.MaxFileSize FOUND` — только из ответа Claude, без SSH.

---

## Находки

### критично

Нет. `partial` нигде не пишется как `clean`: `clamav` отдаёт `antivirus=partial`, заголовок `X-MKMG-Virus: partial`, в сводке фильтра `antivirus=partial`. Письмо со сбоем проверки по-прежнему 75. Testdata и типичные письма `Duplicate-*` не ловят. Секретов и IP стенда в diff нет.

### важно

Нет. Ответы 1–5 закрыты по существу; мутации раунда 2 (б)(в) теперь краснеют.

### мелочь

1. **ADR-0011, SKELETON и подсказка антивируса не знают `partial` и HOLD на дубль**  
   `docs/adr/0011.md:12`, `docs/SKELETON.md:36`, `src/gw/settings/check_defs.py:12-14`  
   Суть: ADR и подсказка по-прежнему: до правил hold только вирус и битый MIME. `partial` доставляется (`hold_reason` его не держит — так и задумано до этапа 3). Дубль `Content-Type` / `Content-Transfer-Encoding` теперь `broken` → HOLD. SKELETON перечисляет только старые огрехи `defects`. На путь письма не влияет.  
   Предлагаю: дописать в ADR/SKELETON/подсказку en+ru: лимит clamd → `partial` (не hold до правил); дубль CT/CTE → hold.

2. **`TOLERATED_DEFECTS` больше не читается**  
   `src/gw/mail/scanners.py:36-40`, `:152-156`  
   Суть: после ответа 4 любой неструктурный дефект идёт в `tolerated` через `else`. Кортеж остался комментарием в коде, классификацию не задаёт.  
   Доказано: `rg TOLERATED_DEFECTS` — только определение.  
   Предлагаю: убрать кортеж или снова использовать его, если список «известных огрехов» ещё нужен.

3. **Дубль `Content-Transfer-Encoding` юнитом не закрыт**  
   `tests/test_checks.py:401-406`, `src/gw/mail/scanners.py:149-151`  
   Суть: код ловит оба имени; тест только `Duplicate-content-type`. Мутация (б) снимает весь цикл и тест красный. Убрать из цикла одно `content-transfer-encoding` — этот тест останется зелёным. Локально два CTE → `broken` / `Duplicate-content-transfer-encoding` / hold `broken MIME`.  
   Предлагаю: такой же тест на два CTE.

---

## Ответы 1–5

1. **Исправлено по существу.** В `clamd.conf` есть `AlertExceedsMax yes`. Ответ `stream: Heuristics.Limits.Exceeded.* FOUND` → `Result("antivirus","partial")`, не `clean` и не `virus`. `hold_reason` держит только `virus` и `broken` — `partial` даёт `None`, письмо проходит с явным вердиктом (решение — правила этапа 3, как в ответе Claude). `headers`: `X-MKMG-Virus` = `partial`. Поиск по репо: присвоения `clean` только у `: OK`. Мутация (а) — 1 failed. `install.sh` копирует `clamd.conf` при расхождении и перезапускает `mkmg-clamd`. `MaxFileSize 100M` / `MaxScanSize 400M` оставлены — лимиты сканирования не поднимали; сверх них теперь `partial`, не тихий OK. Живой clamd Cursor не гонял — 👀.

2. **Исправлено.** Появились `test_policy_passes_check_timeout_to_spf` (настройка 13 → в lookup 13.0) и `test_trace_record_includes_verdicts`. Мутации (в) и (г) — по 1 failed (в раунде 2 было 0 / 0). В `_spf` по-прежнему `timeout=float(v["check.timeout_seconds"])`.

3. **Исправлено по существу.** На каждой части `walk()` два `Content-Type` или два `Content-Transfer-Encoding` → `broken` + `Duplicate-…`, hold «broken MIME». Образец раунда 2 (сначала `text/plain`, потом `multipart/mixed`): `mime=broken`, `get_content_maintype()` по-прежнему `text` (first-wins) — письмо теперь не уходит дальше. Два одинаковых `text/plain` тоже hold (клиенты всё равно могут разойтись в выборе). Регистр `CONTENT-TYPE` ловится. На части внутри multipart дубль CT → hold.

4. **Исправлено.** Ветка `else` пишет имя любого прочего дефекта в `defects`. Образец multipart + CTE base64, тело не base64: `defects` / `InvalidMultipartContentTransferEncodingDefect`. Testdata `broken-mime.eml` по-прежнему `broken`.

5. **Исправлено.** CHANGELOG: тесты 131, упомянуты `AlertExceedsMax` → `partial`, MIME `defects`, таймаут SPF, `trace`.

Соседнее после фикса: 131 passed; testdata и типичные письма — ниже.

---

## `Duplicate-*` на обычных письмах

Проверка только `content-type` и `content-transfer-encoding`. Два `Received` / `To` / `Subject` на вердикт не влияют.

| Образец | `mime` | hold |
| --- | --- | --- |
| testdata `clean.eml` / `gtube.eml` / `dkim-bad.eml` (LF и CRLF) | `ok` | нет |
| testdata `broken-mime.eml` (LF и CRLF) | `broken` | broken MIME |
| CRLF text/plain + CTE 8bit | `ok` | нет |
| без `MIME-Version` | `ok` | нет |
| quoted-printable, windows-1251 | `ok` | нет |
| два `Received`, два `To`, два `Subject` | `ok` | нет |
| multipart/alternative | `ok` | нет |
| multipart/mixed + вложение base64 | `ok` | нет |
| вложенный alternative внутри mixed + PDF | `ok` | нет |
| multipart/related | `ok` | нет |
| свёрнутый `Content-Type` (boundary на следующей строке) | `ok` | нет |
| base64 без `=` | `defects` | нет |
| два `Content-Type` (разные или одинаковые) | `broken` `Duplicate-content-type` | broken MIME |
| `Content-Type` + `CONTENT-TYPE` | `broken` | broken MIME |
| два CTE | `broken` `Duplicate-content-transfer-encoding` | broken MIME |
| образец раунда 2 (plain, затем multipart) | `broken` | broken MIME |
| два `Content-Disposition` | `ok` (в проверку дублей не входит) | нет |
| два `MIME-Version` | `ok` | нет |

Ложного HOLD на testdata и на перечисленных типичных письмах нет. У testdata по одному `Content-Type`, CTE нет.

`partial` локально: `hold_reason` = `None`, заголовки содержат `('X-MKMG-Virus', 'partial')`, исход фильтра был бы `passed`.

---

✅ Проверено автоматически: `tools\verify.ps1` — ruff чисто, pytest **131 passed**, 0 failed; мутации (а)(б)(в)(г) — **1 / 1 / 1 / 1** failed из 131; после отката снова 131, дерево чистое; локальный MIME (таблица); graphify update.

👀 Требует ручной проверки: стенд Cursor не открывал — 52/52 и INSTREAM 101 МБ → `Heuristics.Limits.Exceeded.MaxFileSize FOUND` только из ответа Claude. На стенде: `/etc/mkmg/clamd.conf` содержит `AlertExceedsMax yes` и clamd перезапущен после выкладки; письмо больше `MaxFileSize` при поднятом `mail.message_size_limit_mb` даёт в `trace` `antivirus=partial`, не `clean`; `mkmg trace` глазами — ключ `verdicts`.

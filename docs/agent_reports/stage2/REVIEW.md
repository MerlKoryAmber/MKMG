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
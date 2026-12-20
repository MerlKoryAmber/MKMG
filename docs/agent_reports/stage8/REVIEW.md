# REVIEW: этап 8 (укрепление), раунд 1

Исполнитель: Cursor (проверяющий). Автор кода: Claude.
ТЗ: `docs/cursor/TASK-cursor-review-stage8.md`.
Предмет: ветка `feature/stage8-hardening`, коммит `ad30443` (diff от `main`). `HEAD` = `193a360`. `main` = `701bc5b`. ADR-0016 в `main`. Версия 0.8.0.
Время: 20.12.2026, 07:45 МСК.
Код не правился. Мутации — правка на месте, затем `git checkout -- <файл>`. Коммит не делался, стенд не трогался. Создан только этот файл.

Дерево на старте чистое. После мутаций `git status` снова чистый (кроме этого отчёта).

## Команды и сырые числа

- `git diff main...HEAD --shortstat`: **34** файла, **1443** insertions, **23** deletions.
- `tools\verify.ps1` в этом worktree не запускался: нет `C:\Code\MKMG-s8\.venv`, скрипт создал бы его. Тот же гейт (ruff + pytest) на `C:\Code\MKMG\.venv` и `PYTHONPATH=src`: ruff «All checks passed»; pytest **283 passed, 3 skipped**, 1 warning (`StarletteDeprecationWarning`), 67.64 с. Совпало с REPORT (283 / 3). Пропуски: POSIX (`SIGALRM`, права файлов).
- Мутации (каждая — правка → полный pytest → откат файла):
  1. MIME-лимит снят (`scanners.mime`, условие `if False and …`) → **2 failed, 281 passed, 3 skipped**. Упали `test_mime_limits_mark_scanner_bombs_broken`, `test_mime_limits_come_from_settings`.
  2. Проверка бэкапа снята (`backup.check` сразу `return`) → **2 failed, 281 passed, 3 skipped**. Упали `test_backup_writes_checks_and_prunes`, `test_failed_backup_keeps_the_old_ones_and_leaves_no_partial`. В REPORT строителя для этой мутации указан **1** FAIL — здесь ловятся оба теста.
  3. Тревога метрик всегда 0 → **1 failed, 282 passed, 3 skipped**. Упал `test_metrics_counts_queue_and_alerts`.
  4. `time_limit` Postfix снят → **1 failed, 282 passed, 3 skipped**. Упал `test_postfix_gets_the_time_limit_and_process_count`.
- `"C:\Program Files\Git\bin\bash.exe" -n` по `scripts/*.sh`: `failtest.sh` **0**, `install.sh` **0**, `loadtest.sh` **0**, `uninstall.sh` **0**, `verify.sh` **0**.
- Локально (не стенд), без записи в репозиторий:
  - MIME, лимит глубины 20 / частей 500: обёртка 5 → `ok`; обёртка 20 → `broken TooDeep (parts 21, depth 21)`; 50/100/200/400 → `TooDeep`; 800 → `TooManyParts (parts 801, depth 801)`; 499 частей → `ok`; 500 частей → `broken TooManyParts (parts 501)` (`_shape` считает и контейнер). Обёртка **900** при `max_depth=100` → `TooDeep (parts 901, depth 901)`. Обёртка **990 / 1000 / 1100 / 1500 / 2000** → **`RecursionError: maximum recursion depth exceeded`** (`sys.getrecursionlimit()` = 1000). `scanners.mime` исключение не ловит; фильтр ловит любой `Exception` и возвращает **75**.
  - Бэкап: источник `/var/lib/mkmg` подменён на несуществующий путь → `run_backup` **успех**, в манифесте `data.tar.gz` **entries 0**, **54** байта. В архив `/etc/mkmg` попали `mail.key`, `ad.secret`, `mkmg.env`, `dkim/mkmg.key`, `tls/smtp.key`; в архив данных — `quarantine/a.enc` и `tls/console.key`. `prune` снял только `mkmg-20200101-000000`, каталоги `mkmg-2026` и `notes` остались. Симлинк на этой Windows не создался (`WinError 1314`) — поведение `tar.add` и `prune` при симлинке здесь не гонялось; в коде `prune` отбрасывает `is_symlink()`, у `tarfile.TarFile.add` в 3.12 цель по умолчанию не разыменовывается.
  - Права бэкапа на Windows зонд дал `40777` / `100666` — это не Linux; `verify.sh` на стенде проверяет 700/600, Cursor стенд не открывал.
  - Метрики: 3 deferred при пороге 2 → `mkmg_postfix_queue_up 1`, `mkmg_queue_alert 1`, HELP/TYPE по **6** семействам. `postqueue` rc 1 → `queue_up 0`, счётчики очереди 0, тревога 0.
  - `from gw.doctor` на Windows: `ModuleNotFoundError: grp` — ожидаемо; список правил сверен чтением файла.
- Стенд Cursor не открывал. 119/119, failtest 5/5, loadtest 1200/1200, 0 AVC — из REPORT, без SSH.
- `tools\graphify.ps1 update .` → **2052** узлов, **4720** рёбер.

---

## Находки

### критично

Нет. На разобранных отказах письмо не пропадает без следа: сторож и любой сбой фильтра → 75, исходное остаётся в очереди Postfix; MIME сверх лимита на входе → `broken` → стартовое правило «Broken MIME» → карантин вложений, не 5xx; нет правил — `hold_reason` даёт hold. SIGALRM во время `reinject` потери не даёт: выход 75, получатель ещё не в `DONE`, повтор допустим. Глубокая MIME-бомба даёт 75 и крутится в очереди (важно 1), до `maximal_queue_lifetime` письмо на месте.

### важно

1. **Лимит глубины MIME не срабатывает на бомбе глубже ~990: разбор падает раньше проверки**  
   `src/gw/mail/scanners.py:148-152`, `src/gw/mail/filter.py:176-185`  
   Суть: ADR-0016 п. 1 и ТЗ 8a — больше `mime.max_depth` → `mime: broken` и карантин. Проверка стоит после `email.message_from_bytes`. На этой сборке Python 3.12 обёртка 900 ещё разбирается и даёт `TooDeep`; обёртка 990 даёт `RecursionError`. Фильтр переводит любое исключение в 75, Postfix повторяет то же письмо. В карантин бомба не попадает, очередь держит её до срока жизни. Это не тихая потеря, но лимит, ради которого этап, обходится.  
   Доказано: локальный вызов `scanners.mime(nested(990), 500, 20)` → `RecursionError`; 900 при `max_depth=100` → `broken TooDeep`.  
   Предлагаю: ловить `RecursionError` (и отказ разбора) в `mime()` и возвращать `broken`; либо считать глубину до полного разбора. Тест: письмо глубже лимита рекурсии даёт `broken`, не исключение.

2. **Сторож SIGALRM может оборвать `reinject` после того, как `sendmail` уже принял копию**  
   `src/gw/mail/dispatch.py:151-153`, `src/gw/mail/filter.py:115-120,147-185`, `src/gw/mail/dispatch.py:35`  
   Суть: ТЗ п. 1. `_mark(..., "delivered")` пишется после успешного `reinject`. SIGALRM → `FilterTimeout` → 75, `set_outcome` не трогает только уже `DONE`. Пока статус не `delivered`, повтор шлёт ту же группу ещё раз. Потери нет (at-least-once, как в шапке `dispatch.py`). Окно было и у таймаута `sendmail` 120 с; сторож добавляет обрыв посреди этих 120 с. `subprocess.run` при исключении из обработчика убивает дочерний `sendmail`; если pickup уже принял письмо, копия в очереди остаётся, исходное тоже. Учёт `DONE` спасает только группы, чей `_mark` успел закоммититься.  
   Доказано: порядок в исходнике (`reinject` раньше `_mark`); SIGALRM на этой Windows нет, стенд не трогался — сам обрыв `sendmail` не гонялся.  
   Предлагаю: на время `reinject` не давать сторожу убивать уже начатую сдачу (отложить сигнал / отдельный срок), либо после SIGALRM во время `sendmail` считать группу сданной только если `sendmail` вернул 0, и не повторять её. Тест на POSIX: оборвать `reinject` после «успеха» sendmail и проверить, что повтор не шлёт вторую копию — либо явно записать at-least-once как принятый хвост.

3. **`restorecon` в `install.sh` идёт до создания подкаталогов `/var/lib/mkmg`**  
   `scripts/install.sh:116`, затем `160`, `162`, `172`, `217`  
   Суть: модуль и fcontext ставят тип `mkmg_var_lib_t` на дерево. `restorecon -R` вызывается один раз, сразу после fcontext. Каталоги `quarantine`, `model`, `tls`, `requests`, `metrics` создаются позже. На обновлении стенда они уже есть — гейт видит метку `quarantine` = `mkmg_var_lib_t` (REPORT). На чистой установке новые каталоги получают метку создающего процесса, без второго `restorecon`. Режим хоста скрипт не меняет (`getenforce` только в лог). Повторный `semanage fcontext -a || -m` на месте.  
   Доказано: порядок строк `install.sh`. Какая метка будет у только что созданного `quarantine` на AlmaLinux, здесь не снималось (Windows, стенд не трогали) — **гипотеза** по семантике SELinux: без `type_transition` новый каталог не обязан унаследовать тип родителя. В enforcing фильтр снова писал бы карантин не в `mkmg_var_lib_t`.  
   Предлагаю: `restorecon -R /var/lib/mkmg` в конце install, после всех `install -d`. Проверка: чистая установка, `stat -c %C` на `quarantine` и `metrics`.

4. **Бэкап при пропавшем каталоге данных считается успешным, затем `prune` может снять старые полные копии**  
   `src/gw/backup.py:52-54,141`  
   Суть: ADR-0016 п. 5 — в архиве данные и ключи, проверка до чистки. `_tar` при отсутствии каталога пишет пустой `.tar.gz` (`if os.path.isdir(src)`), `check` сверяет sha256 и число файлов с этим же пустым архивом. Неудача `pg_dump` старые копии не трогает — это тесты ловят. Пропажа `/var/lib/mkmg` даёт «успех» с `entries 0`, после `keep_days` старые бэкапы удаляются.  
   Доказано: `run_backup` с несуществующим источником → каталог `mkmg-20261220-033000`, манифест `entries 0`, 54 байта.  
   Предлагаю: нет каталога-источника → ошибка, без `prune`. Тест: `run_backup` на отсутствующий `data` не создаёт готовый `mkmg-*` и не удаляет старый.

5. **`failtest.sh`: нет `set -e`, после `mount` нет проверки; при срыве монтирования `dd` пишет в настоящий карантин**  
   `scripts/failtest.sh:11,113-115`  
   Суть: ТЗ п. 6 и PLAN.md §1.2 п. 9 — диск стенда не заполнять, соседей не валить. Сценарий «диск полон» задуман как tmpfs 1 МиБ поверх карантина. Скрипт с `set -uo pipefail` без `-e`. Если `mount` не удался (нет модуля, занято, ошибка context), `dd if=/dev/zero of=$QDIR/claude-fill` заполняет настоящий `/var/lib/mkmg/quarantine` и дальше диск хоста. `cleanup` по `trap EXIT` снимает tmpfs, будит clamd, поднимает службы и возвращает настройки — это на месте; синтетика `claude-` чистится. Сверка `reconcile`: PASS только при `r5=0`, пустой очереди, `delivered+quarantined=accepted`, `accepted+4xx=N` — при потере равенство не сходится. Лаборатория: проверка `mkmg-test-sink`. Соседние юниты скрипт не останавливает; в конце печатает их `is-active`.  
   Доказано: чтение `failtest.sh`. Прогон на стенде Cursor не делал.  
   Предлагаю: `set -euo pipefail` (или явный выход) и `mountpoint -q "$QDIR"` до `dd`. Иначе не начинать сценарий диска.

6. **`loadtest.sh` печатает `LOST OR STUCK`, код выхода остаётся 0**  
   `scripts/loadtest.sh:9,97-106`  
   Суть: ТЗ 8b — нагрузка и сверка, что принятое дошло. Python в конце пишет `RESULT OK` или `LOST OR STUCK`, bash этот текст не читает и не вызывает `exit`. Потеря или застрявшая очередь не валят скрипт. Sink проверяется, синтетика `claude-load-` снимается в `trap`. Настройки скрипт не меняет.  
   Доказано: чтение скрипта, после блока Python нет проверки `RESULT` и нет `exit`.  
   Предлагаю: код выхода 1, если `delivered != accepted` или очередь не пуста.

7. **Смена `filter.time_limit_seconds` в консоли не пересобирает `mkmg-in/out_time_limit` Postfix**  
   `src/gw/web/pages_config.py:37,49,273-275`, `src/gw/settings/hardening_defs.py:31-38`, `src/gw/mail/postfix.py:185-186`  
   Суть: ADR-0016 п. 2 — последний рубеж Postfix = предел фильтра + 60 с. Сторож фильтра читает настройку из БД на каждое письмо. Предел Postfix попадает в `main.cf` только при `mkmg postfix apply`. Страница System → Options сохраняет `filter.time_limit_seconds` с `apply=False`, заявки root `apply` нет. Подсказка настройки говорит, что Postfix остановит фильтр через минуту после предела — после сохранения из консоли это верно только для старого значения в `main.cf`. `filter.processes` лежит на Mail Proxy → Options, там `apply=True`. Письмо из-за рассинхрона не теряется: при увеличении предела Postfix убьёт фильтр раньше сторожа и отложит; при уменьшении сработает сторож. Обещанный зазор 60 с после сохранения из консоли не держится, пока кто-то не сделает apply.  
   Доказано: `PAGES["system"]` третий флаг `False`; POST вызывает `rootreq.submit(..., "apply")` только при `apply and keys`.  
   Предлагаю: после сохранения `filter.time_limit_seconds` ставить заявку `apply`, как для настроек Postfix; в подсказке сказать, что без apply предел Postfix не меняется.

### мелочь

1. **Исходящий MIME сверх лимита стартовый набор не кладёт в карантин**  
   `src/gw/rules/starter.yaml:57-61,81-94`, `src/gw/mail/checks.py:64`  
   Вердикт `mime: broken` ставится в обе стороны. Правило «Broken MIME» только `direction: in`. Исходящее с 600 частями при стартовом наборе уходит дальше (вирус/спам исходящих — свои правила). Не 5xx. Так было устроен стартер до этапа 8; этап 8 сделал бомбу `broken`, исходящего правила не добавил. Гейт шлёт бомбу только на порт 25.  
   Предлагаю: такое же правило на `direction: out` или явно записать в ADR, что исходящий broken MIME решает текущий набор.

2. **После `mime: broken` ClamAV и SpamAssassin всё равно вызываются**  
   `src/gw/mail/checks.py:64-70`  
   Лимит частей/глубины отсекает обход дерева в `mime()`, сырые байты по-прежнему уходят в clamd/spamd. Для бомбы из тысяч частей это уже после разбора. Имеет смысл не звать сканеры при `broken`, если цель — не кормить их бомбой.

3. **Тест панели не проверяет, что предупреждение появляется**  
   `tests/test_hardening.py:265-276`  
   Три проверки — отсутствие «Слишком много отложенных писем». При пороге 1 и одном deferred в фикстуре (`1` не больше `1`) предупреждения и не должно быть. Если `queue_alert` всегда ложь, тест останется зелёным. Появление бейджа при `deferred > порога` не зафиксировано.  
   Предлагаю: порог 0 уже покрыт; добавить случай `alert_deferred` меньше числа deferred и assert на русскую строку.

4. **Гейт считает AVC только с `comm="mkmg"`**  
   `scripts/verify.sh:505-506`  
   Фильтр — скрипт venv; в журнале `comm` может быть `python3`. Тогда отказ SELinux гейт не увидит. На стенде REPORT пишет 0 AVC и отдельно 353 старых записи как контроль счётчика — Cursor журнал не смотрел, **гипотеза**.  
   Предлагаю: считать AVC по `mkmg_var_lib_t` / пути `/var/lib/mkmg`, не только по `comm="mkmg"`.

5. **В `mkmg.te` не назван тестовый sink**  
   `deploy/selinux/mkmg.te:6`, ADR-0016 п. 3  
   Консоль и root-помощник названы: unconfined, модуль их не ограничивает. Sink (`/var/lib/mkmg-sink`, юнит `mkmg-test-sink`) в комментарии модуля и в ADR нет. На тип `mkmg_var_lib_t` sink не пишет. Для полноты ТЗ п. 2 лучше назвать.

6. **`mkmg doctor` не смотрит ключи в `tls-upload`**  
   `src/gw/doctor.py:21-28`, `src/gw/web/pages_users.py:199-204`  
   Список секретов совпал с `install.sh` и ADR: `mkmg.env`, `mail.key`, `ad.secret`, `tls/*.key` SMTP, `dkim/*.key`, ключ консоли, пароль админа; каталоги `/etc/mkmg`, `dkim`, `tls`, `/var/lib/mkmg`, `quarantine`. Нет файла — пропуск. Симлинк — `lstat`, отказ. Загрузка сертификата кладёт `tls-upload/<hex>.key` с `chmod 600`; в правилах doctor этого шаблона нет. Файл временный.  
   Предлагаю: правило на `/var/lib/mkmg/tls-upload/*.key` или удаление сразу после установки сертификата (проверить, что root так делает).

7. **Восстановление в README не останавливает таймеры этапа 8**  
   `README.md:39-45`  
   Шаги выполнимы: check → стоп postfix/policy/web/console → dropdb/createdb/`pg_restore` → tar в `/etc` и `/var/lib` → `restorecon` → `db upgrade`, `postfix apply`, `checks apply`, службы. Не указаны `mkmg-metrics.timer`, `mkmg-backup.timer`, `mkmg-quarantine.timer`: во время подмены файлов таймер метрик может писать в `/var/lib/mkmg`.  
   Предлагаю: в шаг 1 добавить останов этих таймеров.

8. **`SKELETON.md` у `uninstall.sh` не говорит, что `--purge` снимает модуль SELinux**  
   `docs/SKELETON.md:102`, `scripts/uninstall.sh:54-55`  
   В коде `--purge` делает `semanage fcontext -d` и `semodule -r mkmg`. Без `--purge` модуль остаётся — данные на месте, это нормально. Карта отстаёт.

9. **В REPORT мутация «проверка бэкапа снята» дала 1 FAIL, здесь 2**  
   Расхождение сырых чисел, не дыра в тесте: оба `test_backup_*` краснеют. Имеет смысл поправить REPORT.

---

## Что сверилось с ТЗ

1. **Письмо не теряется.** Сторож: `filter.time_limit_seconds`, при недоступной БД — 300 с; SIGALRM → 75. Postfix `mkmg-in/out_time_limit` = предел + 60 (тест ждёт 260 с при пределе 200). MIME сверх лимита → `broken`; вход со стартером → карантин вложений (гейт строителя). Потеря на этих путях не показана. Двойная доставка при обрыве `reinject` — важно 2. Глубина ~990 — важно 1.
2. **SELinux.** `mkmg.te`: тип `mkmg_var_lib_t`, allow только `postfix_pipe_t` на dir/file этого типа. `install.sh` режим хоста не трогает, fcontext `-a || -m`, `semodule -i`. `uninstall.sh --purge` снимает fcontext и модуль. Консоль и root-помощник в `.te` названы. Порядок `restorecon` — важно 3. Чистую установку и enforcing Cursor не проверял.
3. **Бэкап.** umask 077, каталог 700, проверка до `prune`, ошибка сносит только `.partial`, старые на месте (тест). `prune` только имя `mkmg-YYYYMMDD-HHMMSS`, не `keep`, не симлинк. Ключи в архивах есть (зонд). README восстановления — шаги есть; таймеры — мелочь 7. Пустой источник — важно 4. Симлинки внутри данных на Windows не создались.
4. **Метрики.** HELP/TYPE, метки `queue` / `direction`+`outcome` / `kind`. Запись через `.prom.new` и `replace`. `postqueue` отказ → `queue_up 0`. Юнит без `NoNewPrivileges` — в комментарии setgid `postdrop`; REPORT: первый гейт 118/119 как раз на этом.
5. **`doctor`.** Список секретов полный относительно install и ADR; симлинк отвергается; необязательный файл можно не создавать. `tls-upload` — мелочь 6. На стенде Cursor `doctor` не запускал.
6. **failtest / loadtest.** Только при живом sink. failtest: trap EXIT, umount, SIGCONT clamd, старт служб, возврат `ad.servers` и `check.timeout_seconds`, чистка `claude-fail-`. Сверка failtest при потере не проходит. Дыры: важно 5 и 6. Соседей юниты не останавливают; failtest в конце печатает linuxops-web/nginx/cockpit/sshd. Loadtest соседей не печатает и службы не трогает.
7. **Консоль.** Настройки этапа 8 на System → Options и Mail Proxy → Options. Подписи и пояснения есть в `messages.po` ru. На панели «отложено: N» и «Слишком много отложенных писем». `alert`/`confirm`/`prompt` в новых файлах нет. Рассинхрон time_limit — важно 7.
8. **Мутации.** 2 / 2 / 1 / 1 — все четыре пойманы тестами.
9. **Гейт и graphify.** Числа выше.

Направление по порту, конверт vs заголовок, 550 вместо 450 на этом diff не ломались. Адресов стенда в новых файлах нет. Соседей стенда Cursor не проверял.

---

Итог раунда 1: **0 критично / 7 важно / 9 мелочь**.

✅ Проверено автоматически: ruff чисто; pytest 283 passed, 3 skipped; мутации 2 / 2 / 1 / 1; `bash -n` пяти скриптов = 0; локальные прогоны MIME (в т.ч. RecursionError на глубине 990), пустой источник бэкапа, состав архивов ключей, `prune` чужих имён, формат метрик и `queue_up 0`; `graphify.ps1 update .`.

👀 Требует ручной проверки: стенд (Cursor не заходил) — гейт 119, failtest 5/5, loadtest, метки SELinux на чистой установке, `doctor`, соседи; UI новых настроек и предупреждение очереди в браузере; POSIX-симлинки в бэкапе и `prune`. Приёмка — человек.

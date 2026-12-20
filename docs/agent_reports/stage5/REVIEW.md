# REVIEW: этап 5 (консоль), раунд 1

Исполнитель: Cursor (проверяющий). Автор кода: Claude.
ТЗ: `docs/cursor/TASK-cursor-review-stage5.md`.
Предмет: ветка `feature/stage5-console`, коммит `bc63f21` (diff от `main`). `HEAD` на момент проверки = `d0103a0` (коммит ТЗ). `main` = `cada2a6`. Версия 0.5.0. ADR-0013.
Время: 20.12.2026, 05:00 МСК.
Код коммита не правился. Мутации — во временном worktree `d0103a0`, затем `git checkout -- <файл>`. Коммит не делался, стенд не трогался. Создан только этот файл.

Во время проверки в `C:\Code\MKMG` появились незакоммиченные правки другой сессии (ядро CSRF/`StaleForm`, шаблоны, каталог, docs). Они **не** входят в предмет ТЗ; числа ниже — по чистому дереву коммита / worktree `d0103a0`.

## Команды и сырые числа

- Старт: `git status` чисто, ветка `feature/stage5-console`. `git diff main...bc63f21 --shortstat`: **75** файлов, **7835** insertions, **276** deletions. `git diff main...HEAD --shortstat`: **76** файлов, **7876** / **276** (плюс файл ТЗ).
- `tools\verify.ps1` на чистом дереве до правок соседней сессии: ruff «All checks passed»; pytest **228 passed**, 1 warning (`StarletteDeprecationWarning` про httpx/testclient), 58.75 с; `VERIFY: OK`. Совпало с CHANGELOG (228). Повтор в worktree после отката мутаций: **228 passed**, 55.86 с.
- Мутации (каждая — правка в worktree → pytest → `git checkout -- <файл>`):
  1. `web/core.need`: снята `if not p.can(perm)` → **2 failed, 226 passed**. Упали `test_role_pages[qmanager-…]` и `test_auditor_cannot_save_a_rule`.
  2. `web/core.form`: CSRF отключён (`if False and …`) → **1 failed, 227 passed**. Упал `test_csrf_required_for_changes` (`200 == 403`).
  3. `dispatch`: личные списки без `env.direction == "in"` → **0 failed, 228 passed**. Регресс «списки на исходящих» юниты не ловят.
  4. `rootreq.check`: для `restart` снята проверка `OUR_SERVICES` → **2 failed, 226 passed**. Упали `test_request_shapes_are_checked` и `test_run_all_runs_fixed_commands_and_records`.
- Каталог: пустой `msgstr` у `"Mail Filter"` → `test_every_interface_string_has_russian` падает (`['Mail Filter'] == []`); `test_every_page_renders_for_admin[ru]` тоже падает на `/dashboard`. Тест полноты **может** провалиться на извлечённых строках.
- `"C:\Program Files\Git\bin\bash.exe" -n scripts/install.sh` → **0**; `uninstall.sh` → **0**; `verify.sh` → **0**.
- Локально (не стенд), без записи в репозиторий, код коммита:
  - `_safe_next`: `https://evil.example`, `//evil.example`, `/\evil.example` → `/dashboard`; `/rules` → `/rules`. POST `/login` с `next=https://evil.example` → 303 `/dashboard`.
  - cookie при `secure_cookies=True`: `HttpOnly; SameSite=strict; Secure`. В юнит-клиенте `secure_cookies` не включён — флага Secure в тесте нет.
  - `/lang` с `Referer: https://testserver.evil.example/phish` → 303 `/`; свой referer → свой URL.
  - роли POST: audit настройки/очередь/пользователи → **403**; qmanager `/rules/save` → **403**; helpdesk правило и restart → **403**; audit GET `/rules/new` → **403**.
  - переименование группы `probe-who` → `probe-who-2`: у правила `from=['probe-who-2']`, version **2**. Удаление используемой группы → `RuleError`. Правило с `from: no-such-group` не сохранилось.
  - реестр **59** ключей, на вкладках консоли **59**, дублей **0**, пропусков **0**, лишних **0**. Служебных ключей вне UI нет.
  - `set_many`: `spam.max_size_kb=777` вместе с нечисловым high → HTTP **400**, в БД max_size остался **1024**.
  - вирус + welcomelist отправителя: rc фильтра **0**, доставок **0**, элемент virus `held`.
  - портал: GET вирусного id → 303 `/portal`; POST release → **409**, state `held`; POST delete (пачка и карточка) → **303** `ok=deleted`, state **`deleted`**.
  - XSS: тема `<script>alert(1)</script>` на странице карантина — сырого тега нет, есть `&lt;script&gt;`. HTML письма тест `test_quarantine_view_is_plain_text` уже режет.
  - ru UI `/admin`: в HTML есть `Status`, `Syslog`, `Tasks`; `Службы` есть, `Статус` нет. `/config` вкладка Options → `Параметры`.
  - ru UI ошибка сохранения правила: `bad: priority must be a number 0..100`.
  - CSRF с чужим токеном → 403 и текст про роль, не про устаревшую форму.
  - без сессии `/dashboard`, `/portal`, `/rules` → 303 на вход. Сессия портала на `/dashboard` и `/quarantines/spam` → 303.
  - исходящее на локальный ящик с blocklist: без мутации доставлено `u@example.local`; с мутацией 3 — доставок 0.
- Стенд Cursor не открывал. 91/91 из CHANGELOG — без SSH.
- Навигация: `tools\graphify.ps1 query "console login CSRF role cookie session"` (граф на старте ещё слабо знал новые модули). В конце ТЗ: `graphify.ps1 update .`.
- Поиск: `alert(`/`confirm(`/`prompt(` в `src/gw` — пусто. Секретов и IP стенда в коде/тестах/install нет (`10.0.0.0/8`, `10.0.0.5` — нейтральные примеры). Модули: `auth.py` **341** строк, `pages_filter.py` **317**.

---

## Находки

### критично

Нет. Обход входа на разобранных GET/POST не найден: без cookie — редирект на `/login` или `/portal/login`. Роль режется в `need` на сервере. CSRF на изменениях через `form`. Письмо на пути личных списков не теряется: вирус welcome-листом не обходится, исходящие в текущем коде списки не применяют. Секреты в git не клались.

### важно

1. **Портал удаляет вирусное письмо, которое сам не показывает**  
   `src/gw/web/pages_portal.py:65-72`, `:117-124`, `src/gw/web/pages_quarantine.py:70-80`  
   Суть: ADR-0013 п. 6 и ТЗ п. 1 — портал видит свои адреса, вирус не выпускается. GET карточки отвергает `kind not in (spam, attachment)`. POST пачки и карточки зовут `_act` только с фильтром `recipient in mine`, без проверки `kind`. `qstore.delete` вирус не запрещает. Владелец ящика, зная числовой id, удаляет свой вирус из карантина. Выпуск того же id даёт 409 и элемент остаётся `held`. Тест `test_portal_never_shows_or_releases_a_virus` проверяет только release.  
   Доказано: локальный прогон — после POST delete state=`deleted`; после release state=`held`.  
   Предлагаю: в `_act` для портала (`recipients is not None`) пропускать элементы с `kind not in PORTAL_KINDS`; тест: POST delete вирусного id → state всё ещё `held`.

2. **На русской Administration вкладки Status / Syslog / Tasks остаются английскими; тест полноты их не видит**  
   `src/gw/web/pages_admin.py:68-75`, `tests/test_i18n.py:56-64`, `:76-78`, `tests/test_console.py:94-95`  
   Суть: PLAN §4.1 и ТЗ п. 6 — ни одной строки без перевода. Подписи вкладок передаются в `tr(label, lang)` переменной; Babel извлекает только литералы. В `.po` нет `Status`, `Syslog`, `Tasks` (`Services` попал из другого места). Прогон ru `/admin`: в HTML `Status`, `Syslog`, `Tasks`. Тест страниц на ru проверяет только «Почтовый фильтр» и «Администрирование». Мутация пустого перевода `Mail Filter` тест каталога роняет — на извлечённых строках проверка живая, на этих вкладках нет.  
   Доказано: прогон клиента; `tr("Status","ru")=="Status"`.  
   Предлагаю: литералы `_("Status")` / `tr("Status", lang)` (как уже сделано для Local Users) и добавить вкладки admin в `table_msgids`; в тесте ru-страницы искать переводы вкладок, не два пункта меню.

3. **Мутация «личные списки на исходящих» не роняет ни один тест**  
   `src/gw/mail/dispatch.py:98-99`, `tests/test_console_ops.py:120-125`  
   Суть: ТЗ п. 3 и 8, PLAN §5.3 — списки только для этого получателя и (ADR-0013 п. 7) только на входящих. Код сейчас ограничивает `direction == "in"`. Тест исходящих шлёт на `someone@example.org`: даже без проверки направления `adjust` ищет списки получателя, у внешнего адреса списка владельца нет, письмо всё равно доставляется. Регресс «забыли `direction == "in"`» набор из 228 не ловит.  
   Доказано: мутация 3 — **228 passed, 0 failed**. Контроль: исходящее `direction=out` на `u@example.local` с blocklist на отправителя `pest@` при мутации не доставляется, без мутации доставляется.  
   Предлагаю: в тесте исходящих получатель — локальный ящик со своим blocklist; ждать доставку.

4. **Ошибки форм на русском интерфейсе — английский текст исключений**  
   `src/gw/web/pages_filter.py:251-257`, `src/gw/web/pages_objects.py:158`, `src/gw/web/pages_users.py:133`, `src/gw/settings/registry.py:45-59`, `src/gw/rules/edit.py`, `src/gw/web/auth.py:122`  
   Суть: PLAN §4.1 — тексты ошибок на обоих языках. Обработчики кладут `error=str(exc)`. Сохранение правила с priority 500 при `lang=ru` показывает `bad: priority must be a number 0..100`. Каталог эти строки не содержит, тест полноты их не требует.  
   Доказано: прогон POST `/rules/save`.  
   Предлагаю: коды/msgid для ошибок ввода; `tr` перед показом; тест, что на ru нет английской фразы `must be a number`.

5. **Портал не блокирует перебор и по времени отличает известный логин**  
   `src/gw/web/pages_session.py:149-164`, `src/gw/web/auth.py:224-236`, `tests/test_console_ops.py:55-56`  
   Суть: ТЗ п. 1 — перебор паролей / блокировка и раскрытие учётки. У консоли: scrypt-пустышка для неизвестного имени, блокировка после N неудач (настройки). У портала неизвестный логин в AD не ходит, известный — ходит (`bind`); тест это закрепляет (`binds == ["claude-user@…"]` после попытки `nobody`). Локального счётчика неудач и паузы нет. Сообщение одно («Wrong account or password»), существование учётки из списка AD видно по отсутствию bind.  
   Доказано: чтение обработчика и теста; консольная пустышка на портал не распространяется. Живой замер времени Cursor не делал — разница «сразу / LDAP» следует из кода.  
   Предлагаю: для неизвестного логина всё равно вызывать bind на заведомо неверный UPN или иную постоянную работу; считать неудачи портала той же настройкой `web.login_max_failures` / `web.lockout_minutes`.

6. **`install_certificate` читает upload без `O_NOFOLLOW` и без лимита размера**  
   `src/gw/cli_console.py:143-145`, `src/gw/web/pages_users.py:198-204`  
   Суть: ТЗ п. 2 — symlink и подмена файла. Веб пишет обычные файлы и режет upload до 64 КиБ. Root открывает `Path.read_bytes()`, символическую ссылку проходит. Пользователь `mkmg` может положить в `tls-upload/<16 hex>.crt` ссылку на файл, который сам не читает, и отправить заявку `certificate`. Содержимое в ответ не копируется, кроме текста исключения разбора PEM — утечка байт файла через исключение помечена как **гипотеза**. Следование ссылке и отсутствие потолка размера — факт по коду. Заявки очереди при этом читаются через `_read_safely` с `O_NOFOLLOW`.  
   Предлагаю: открывать upload так же, как `_read_safely`; отвергать нерегулярный файл и размер больше того же `MAX_PEM`.

7. **Каталоги requests / requests-done проверяются `lstat`, дальше путь снова собирается строкой**  
   `src/gw/rootreq.py:169-173`, `:214-218`  
   Суть: комментарий обещает не следовать ссылке, которую может посадить `mkmg`. `lstat` ловит ссылку в момент проверки. Каталог `/var/lib/mkmg` принадлежит `mkmg`, между проверкой и `glob` / `os.open(done/rid.json)` каталог можно сменить на ссылку. Успешная гонка на живой службе — **гипотеза** (на стенде не гонялось). Окно в коде есть: финальный компонент с `O_NOFOLLOW` не защищает подмену родителя.  
   Предлагаю: открыть каталог `O_DIRECTORY|O_NOFOLLOW` и работать через `openat`/`dir_fd`; не собирать путь после проверки.

### мелочь

8. **Срыв CSRF отвечает текстом про роль**  
   `src/gw/web/core.py:148`, `src/gw/web/app.py:84-95`  
   POST без верного токена → 403 и «Your role does not allow this page or action.»  
   Предлагаю: отдельный ответ про устаревшую форму (в соседней незакоммиченной правке это уже начато — в коммит `bc63f21` не входит).

9. **Строки мимо каталога: `OK`, `Python`, `gw_id`**  
   `src/gw/web/templates/base.html:69`, `admin.html:11`, `tracking.html:18`, `audit.html:24`, `quarantine_item.html:14`  
   На ru остаются как есть. Имена языков English/Русский — отдельно, как имена языков.  
   Предлагаю: литералы в `_()`.

10. **Нет юнит-тестов на переименование группы и запрет удаления используемой**  
    `src/gw/rules/edit.py:101-157`, `tests/test_console.py`  
    Локально поведение верное (version 2, `RuleError`). Регресс набор не держит.  
    Предлагаю: два коротких теста.

11. **`QUEUE_ID` шире, чем в ADR-0013**  
    `src/gw/rootreq.py:22`  
    ADR: `^[0-9A-F]{6,20}$`. Код: `^[0-9A-Za-z]{6,20}$`. Оболочки нет, лишнее отвергнет `postsuper`.  
    Предлагаю: сузить до hex, как в ADR, либо поправить ADR.

12. **Сообщение о блокировке подтверждает, что учётка есть**  
    `src/gw/web/pages_session.py:63-65`, `src/gw/web/auth.py:235-236`  
    Неизвестное имя и неверный пароль не различаются. После блокировки текст другой.  
    Предлагаю: тот же текст, что при неверном пароле; факт блокировки — только в audit.

13. **Откат install не перезапускает `mkmg-console`**  
    `scripts/install.sh:268-271`  
    При провале `/health` откатывается symlink и рестартуют web/policy. Консоль могла уже подняться на новом релизе.  
    Предлагаю: в ветке отката `systemctl restart mkmg-console` (и при неудаче health).

14. **Юнит-тест cookie не проверяет `Secure`; клиент собирается без `secure_cookies`**  
    `tests/test_console.py:76-83`, `tests/console_support.py:45-47`, `src/gw/cli_console.py:108`  
    Боевой `mkmg console` ставит `secure_cookies=True`; локально с флагом cookie содержит `Secure`.  
    Предлагаю: в тесте включить флаг и проверить `Secure`.

15. **`docs/handoff/CURRENT.md` не обновлён под срез этапа 5**  
    Файл по-прежнему срез 19.12 и строка «Claude этап 5 — в работе». CHANGELOG, README, SKELETON в коммите этапа есть. На почту не влияет.  
    Предлагаю: обновить handoff перед следующим push docs.

16. **Объём модулей выше ориентира §23**  
    `src/gw/web/auth.py` 341 строка, `pages_filter.py` 317.  
    Предлагаю: разрезать при следующей правке этих файлов.

---

## Разбор по пунктам ТЗ

### 1. Безопасность консоли

Вход: неизвестное имя и неверный пароль — один ответ; пустая проверка scrypt; 5 неудач → lock (тест). Cookie HttpOnly, SameSite=Strict, Secure на HTTPS-службе; в БД только SHA-256 токена. Новый токен на каждый успешный вход. `next` только путь этого сайта. CSRF на всех POST изменений через `form`; логин без CSRF — обычная схема формы входа. Роли: каждый обработчик страниц вызывает `need`; POST audit/qmanager/helpdesk на чужое действие — 403 (прогон). CSP без inline, `frame-ancestors 'none'`. Шаблоны с autoescape; HTML письма на карточке карантина — текст. Портал: только адреса `owner_dn` сессии, поле `owner` в форме списка игнорируется (прогон). Вирус с портала не выпускается. Дыры: удаление вируса с портала (находка 1), перебор/время портала (находка 5). Мутации роли и CSRF тесты ловят (2 и 1 падение).

### 2. Root-запросы

`check` режет чужой kind, кривой id очереди, `sshd`, перевод строки в пароле AD, `../` в имени сертификата. Подмена `service` на диске → `rejected`, `sshd` не вызывался (тест). Файл заявки читается с `O_NOFOLLOW`. Результат и `audit` пишутся. Веб `postsuper` сам не зовёт. Остаток: сертификат и смена каталога (находки 6–7). Мутация пропуска чужой службы — 2 падения.

### 3. Путь письма

Списки: только `direction == "in"`, ключ владельца получателя или адрес, ±100 к счёту, вирус не обходится (прогон). Повтор/DONE/разбиение этапов 3–4 в этом diff не ломались: `dispatch` по-прежнему пропускает DONE, карантин до доставок. Регресс исходящих тестом не закрыт (находка 3). Потери письма в разобранных путях нет.

### 4. Правила из веба

`save_rule` / `save_group` зовут тот же `prepare_*`, что загрузка фильтра. Неизвестная группа не пишется. Переименование переносится в правило с новой версией; удаление используемой группы — отказ (локальный прогон). Наблюдатель сохранить правило не может (тест + стендовый сценарий только из CHANGELOG). Правило из веба сохраняет from/to и блокирует письмо — юнит `test_rule_from_the_web_keeps_from_to_and_changes_mail`. Пустые From/To на списке и в карточке подписаны «any sender» / «any recipient». Тестов rename/delete в наборе нет (находка 10).

### 5. Настройки

Все 59 ключей реестра ровно на одной вкладке (system / mailproxy / spam / virus / LDAP). `set_many` при одной ошибке не пишет соседнее поле. Порядок low ≤ mid ≤ high отвергается формой, значения в БД не меняются (тест). Сохранение почтовых вкладок кладёт заявку `apply`.

### 6. i18n

Каталог `.po`, Babel, тест может упасть на пустом переводе извлечённой строки. Дыры: вкладки admin через переменную (находка 2), ошибки `str(exc)` (находка 4), три литерала в шаблонах (находка 9). Тест страниц на ru не смотрит всю страницу.

### 7. install / uninstall

Порт 8006, самоподписанный сертификат в `/var/lib/mkmg/tls/`, каталоги requests. `--open-firewall`: `--add-port` 25/26/8006, без `--reload`. uninstall снимает `mkmg-console`, `mkmg-root.path`, порты из `/etc/mkmg/firewall-ports`. `bash -n` трёх скриптов — 0. Первый администратор — CLI `mkmg users add`, без пароля в install. Откат health не рестартует консоль (находка 13).

### 8. Мутации

Роль → 2 failed. CSRF → 1 failed. Списки на исходящих → 0 failed. Чужая служба → 2 failed. Числа CHANGELOG по роли и CSRF совпали; исходящие списки CHANGELOG не мутировал.

### 9. Гейт

`verify.ps1` зелёный, 228 passed. `bash -n` трёх скриптов — 0. Стендовый `verify.sh` Cursor не запускал.

---

Итог раунда 1: **0 критично / 7 важно / 9 мелочь**.

✅ Проверено автоматически: ruff чисто; pytest 228 passed; мутации 2 / 1 / 0 / 2; `bash -n` install/uninstall/verify = 0; локальные прогоны входа, ролей, CSRF-next, портала, правил, настроек 59/59, XSS темы, ru-вкладок admin.

👀 Требует ручной проверки: стенд (Cursor не заходил) — вход HTTPS :8006, меню, правило из веба, 403 наблюдателя, очередь/журнал, root apply; UI глазами; живая гонка symlink каталога requests; утечка содержимого через ошибку PEM. Приёмка — человек.

---

# REVIEW: этап 5 (консоль), раунд 2

Исполнитель: Cursor (проверяющий). Автор кода: Claude.
ТЗ: `docs/cursor/TASK-cursor-review-stage5-round2.md`.
Предмет: коммит `93194a5` (diff от `bc63f21`) на `feature/stage5-console`. `HEAD` на момент проверки = `9dd98d0` (коммит ТЗ). Отчёт строителя — `docs/agent_reports/stage5/REPORT.md`.
Время: 20.12.2026, 05:24 МСК.
Раунд 1 выше не менялся. Код не правился. Мутации — в рабочем дереве, затем `git checkout -- <файл>`. Коммит не делался, стенд не трогался. Дописан только этот раздел.

## Команды и сырые числа

- `git status` на старте и после отката мутаций: чисто. `git diff bc63f21...93194a5 --stat`: **50** файлов, **1163** insertions, **234** deletions.
- `tools\verify.ps1`: ruff «All checks passed»; pytest **233 passed, 1 skipped** (symlink — только POSIX), 1 warning (`StarletteDeprecationWarning`), 61.67 с; `VERIFY: OK`. Повтор pytest после отката мутаций: **233 passed, 1 skipped**, 57.79 с. Совпало с CHANGELOG/REPORT (233 + 1 Linux).
- `"C:\Program Files\Git\bin\bash.exe" -n scripts/install.sh` → **0**; `uninstall.sh` → **0**; `verify.sh` → **0**.
- Мутации (правка → pytest → `git checkout --`):
  1. Во всех 14 шаблонах с `{% from "macros.html" import ... with context %}` снято ` with context` → **3 failed**. Упали `test_every_page_renders_for_admin[en]`, `[ru]` (`empty CSRF token in a form on /rules`; в списке токенов шапка непустая, формы страницы пустые) и `test_main_form_token_saves`. Совпало с REPORT (макросы без контекста → 3).
  2. Снята проверка `item.kind not in PORTAL_KINDS` в `_act` → **1 failed**. Упал `test_portal_never_shows_or_releases_a_virus` (`deleted == held`).
  3. Личные списки без `env.direction == "in"` → **1 failed**. Упал `test_outbound_mail_ignores_personal_lists`.
  4. Пустой `msgstr` у `"Enter a number"` → **1 failed**. Упал `test_every_interface_string_has_russian` (`['Enter a number']`).
  5. Снят `PORTAL_THROTTLE.locked` → **1 failed**. Упал `test_portal_sign_in_is_throttled` (после 5 неудач верный пароль дал не 401).
- Локально (не стенд), без записи в репозиторий:
  - троттлинг: после 5 неудач `claude-user` ключи `Claude-User` и `  claude-user  ` заблокированы; `CLAUDE-USER` и имя с пробелами по краям + верный пароль → **401**.
  - после блокировки SAM `claude-user` вход UPN `claude-user@example.local` с верным паролем → **303** `/portal` (отдельный ключ счётчика).
  - 5 неудач `claude-user`, затем **10001** уникальных имён: `len(_fails)=1`, `locked("claude-user")=False`.
  - неизвестный логин портала: bind `mkmg-no-such-user-<hex>@invalid`.
  - ru формы: приоритет 500 → `приоритет — число от 0 до 100`; `spam.max_size_kb=nope` → `Введите число`; короткий пароль и плохое имя — русские тексты `AuthError.ui`; «choose an object type» → `выберите тип объекта`.
  - ru, ещё английский: LDAP `ad.servers=not a host!!!` поле `ad.servers: expected host or host:port: host!!!`; список `not an address` → `Не сохранено: expected an address...`; дубль группы `blocklist` → `Не сохранено: a group named 'blocklist' already exists`; реле-домен → `Недопустимое значение: not a domain name: not, a, domain`; next hop → `Недопустимое значение: expected [host] or [host]:port, e.g. [10.0.0.5]:25`; битый YAML → `Не сохранено: not valid YAML: ...`.
  - ru `/admin`: вкладки `Состояние` / `Службы`; литерал `Python` на месте.
  - без мутации на `/objects/who` токенов CSRF **3**, пустых **0**.
- Каталог: в `.po` **590** строк `msgid` (включая пустой заголовок) → **589** строк, как REPORT; CHANGELOG пишет 514.
- Модули: `auth.py` **349**, `pages_filter.py` **320**, `rootreq.py` **277**.
- `alert(`/`confirm(`/`prompt(` в `src/gw` — пусто. Нейтральный пример `10.0.0.5` в подсказке next hop и `10.0.0.0/8` в подсказке группы.
- Стенд Cursor не открывал. 92/92 из CHANGELOG — без SSH. Тест `test_root_side_never_follows_links` на этой машине skipped (нет `O_NOFOLLOW`). WSL нет.
- В конце ТЗ: `tools\graphify.ps1 update .` → граф 1656 узлов.

## Закрытие находок раунда 1

| № | r1 | Статус | Доказательство |
| --- | --- | --- | --- |
| 1 | портал удаляет вирус | **закрыто** | `_act` пропускает `kind not in PORTAL_KINDS` при `recipients is not None` (`pages_quarantine.py:75-76`). Тест шлёт delete пачкой и с карточки, state `held`. Мутация 2 → 1 failed. |
| 2 | вкладки admin без перевода | **закрыто** | `_admin_tabs` зовёт `tr("Status"…)` литералами (`pages_admin.py:68-75`). Прогон ru `/admin`: `Состояние`, `Службы`. Тест `test_russian_admin_tabs_and_errors` ищет четыре русских подписи. |
| 3 | мутация списков на исходящих не ловилась | **закрыто** | тест: исходящее на `u@example.local` с blocklist. Мутация 3 → 1 failed. |
| 4 | ошибки форм по-английски | **частично** | приоритет, число настройки, пароль, имя учётки, тип объекта — русский текст. Остались английские фразы: LDAP, списки, дубль группы, `{problem}` валидатора, YAML. См. находку 2 раунда 2. |
| 5 | портал без троттлинга и с разным временем | **частично** | `_Throttle`, неизвестное имя ходит в AD с UPN `@invalid`, после 5 неудач AD не спрашивают (тест). Обход: SAM и UPN — разные ключи; сброс словаря после 10000 имён. См. находку 1. Регистр и пробелы по краям закрыты. |
| 6 | сертификат без `O_NOFOLLOW` и лимита | **закрыто** | `install_certificate` читает через `SafeDir.read(..., MAX_PEM)`, отказ без текста исключения (`cli_console.py:147-159`). Веб по-прежнему режет upload до 64 КиБ. |
| 7 | каталоги requests после `lstat` снова путь | **закрыто** по сути гонки родителя | `SafeDir`: `lstat` + `open(O_DIRECTORY\|O_NOFOLLOW)`, файлы через `dir_fd`. Остаток путей — находки 4–5 (не следование ссылке на секрет). Живую гонку на Linux Cursor не гонял. |
| 8 | CSRF отвечает текстом про роль | **закрыто** | `StaleForm` → «This form is out of date…»; тест ждёт `out of date`. |
| 9 | `OK`, `Python`, `gw_id` | **частично** | `OK` → `_("OK")` / «ОК»; `gw_id` подписан «Message ID». `admin.html:11` по-прежнему литерал `Python`. |
| 10 | нет тестов rename/delete группы | **закрыто** | `test_group_rename_is_carried_into_rules_and_used_group_is_kept`. |
| 11 | `QUEUE_ID` шире ADR | **закрыто** | ADR-0013 п. 9 приведён к `^[0-9A-Za-z]{6,20}$` (длинные id Postfix). Код не сужали. |
| 12 | текст блокировки выдаёт учётку | **закрыто** | один текст на неверный пароль и lock (`pages_session.py:95-97`); тест `test_unknown_user_looks_like_wrong_password`. |
| 13 | откат install не трогает консоль | **закрыто** | `install.sh:270` `systemctl restart mkmg-console`; при отсутствии прошлого релиза консоль останавливается (`:277`). |
| 14 | тест cookie без `Secure` | **закрыто** | `test_cookie_is_secure_on_https_service`. |
| 15 | handoff не про этап 5 | **закрыто** | срез 20.12, этап 5, строка Cursor r2. Число строк `auth.py` в хвостах устарело (находка 6). |
| 16 | объём модулей | **нет** (хвост handoff) | `auth.py` **349** (было 341), `pages_filter.py` **320** (было 317). ТЗ r2: смотреть хвосты. Делить при следующей правке — как записано; факт объёма хуже, не лучше. |

## Находки раунда 2

### критично

Нет. Письмо на разобранных путях не теряется. Обход CSRF/ролей на мутациях ловится. Удаление вируса с портала закрыто тестом, который умеет краснеть.

### важно

1. **Троттлинг портала обходится сменой написания логина и сбросом словаря**  
   `src/gw/web/pages_session.py:26-41`, `:192-200`, `src/gw/web/auth.py:266-271`  
   Суть: ключ счётчика — введённое имя (`strip().lower()`), вход принимает и SAM, и UPN одной учётки. Пять неудач по `claude-user` не мешают входу `claude-user@example.local` с верным паролем. Отдельно: при `len(_fails) > 10000` словарь очищается целиком, блокировка реальной учётки снимается; дальше снова bind в AD. Настройка `web.login_max_failures` = 5 для портала тогда не держит перебор. Память ограничена, ценой сброса блокировок. Неизвестное имя на AD уходит как `mkmg-no-such-user-…@invalid` — чужую учётку AD этот bind не запирает (живой AD Cursor не вызывал; в прогоне fake_bind имя оканчивается на `@invalid`). Регистр и пробелы по краям ключ не обходят.  
   Доказано: после lock SAM вход UPN → 303 `/portal`; после 10001 чужих имён `locked("claude-user")` ложно; `CLAUDE-USER` после lock → 401.  
   Предлагаю: ключ троттлинга — канонический `owner.upn` (или `dn`), если имя нашлось в `ad_owners`; иначе нормализованная строка. При переполнении вычищать просроченные записи, не все блокировки. Тест: lock по SAM, верный пароль по UPN → 401; после более чем 10000 чужих имён lock реальной учётки на месте.

2. **На ru в типичных ошибках форм остаются английские фразы; тест каталога их не требует**  
   `src/gw/web/pages_users.py:37-38`, `src/gw/web/labels.py:96-107`, `src/gw/rules/userlists.py:23-37`, `src/gw/rules/edit.py:112`, `src/gw/settings/registry.py:71`, `src/gw/settings/validators.py`, `tests/test_i18n.py:59-60`  
   Суть: PLAN §4.1 и ТЗ п. 5. `SettingError.ui` / часть `RuleError` переведены (прогон: приоритет, «Введите число», пароль). Вкладка LDAP кладёт в поле сам объект `SettingError`, шаблон печатает CLI-строку `ad.servers: expected host or host:port: …` (на Mail Proxy тот же отказ идёт через `labels.setting_error`). `ListError` без перевода: `Не сохранено: expected an address…`. Дубль имени группы — f-string, Babel его не извлекает. Валидатор подставляет английский `{problem}` в русскую рамку. Ключевые слова извлечения теперь видят `SettingError`/`AuthError`/`RuleError`/`QuarantineError` (мутация пустого «Enter a number» роняет тест), но `ListError` в keywords нет, f-string пропускается с warning. Хвост handoff про «ошибки движка» это покрывает лишь частично: LDAP и списки — обычные формы, не движок.  
   Доказано: POST ru, тексты выше.  
   Предлагаю: LDAP — `labels.setting_error`, как `pages_config`; msgid/`ui` у `ListError` и у литералов/шаблонов `RuleError`; валидаторы — msgid, не английская фраза в `{problem}`; в `keywords` добавить `ListError`; тест ru: в ответе LDAP/списка нет `expected host` / `expected an address`.

### мелочь

3. **На русской Administration → Status подпись `Python` без перевода**  
   `src/gw/web/templates/admin.html:11`  
   Прогон ru `/admin`: литерал на месте. Хвост находки 9 раунда 1.  
   Предлагаю: `{{ _("Python") }}` (имя языка исполнения можно оставить, подпись — через каталог).

4. **`SafeDir.read` открывает файл без `O_NONBLOCK`; FIFO в каталоге `mkmg` может задержать root**  
   `src/gw/rootreq.py:167-171`  
   `open(O_RDONLY)` на FIFO ждёт писателя; проверка `S_ISREG` идёт уже после open. `mkmg` может положить FIFO в `requests/` или `tls-upload/`. Живой hang Cursor не воспроизводил (нет Linux). По коду `TimeoutStartSec=15min` у `mkmg-root.service`. Почта этим путём не идёт.  
   Предлагаю: `O_NONBLOCK` при open, затем отказ нерегулярному файлу.

5. **До `SafeDir` root всё ещё трогает каталог путём: `mkdir` / `exists`**  
   `src/gw/rootreq.py:237-241`  
   Ссылку на последнем компоненте `SafeDir` отвергает (`lstat` не каталог). Успешная запись root сквозь такую ссылку по этому коду не следует. Если `requests` — ссылка, `exists()` истинно, дальше `RequestError` не пойман — oneshot падает, заявки ждут. Это отказ службы задач, не чтение секрета.  
   Предлагаю: ловить ошибку открытия каталога, писать отказ в журнал, не ронять разбор остальных заявок без нужды.

6. **Числа в CHANGELOG и handoff не совпадают с деревом**  
   `CHANGELOG.md` (каталог «514 строк»), `docs/handoff/CURRENT.md` (`auth.py` 341)  
   В `.po` 589 msgid; `auth.py` 349 строк. На работу консоли не влияет. REPORT пишет 589 — верно.  
   Предлагаю: поправить числа в CHANGELOG и handoff.

## Разбор по пунктам ТЗ

### 1. Находки раунда 1

Закрыты: 1–3, 6–8, 10–15. Частично: 4 (ошибки форм), 5 (троттлинг), 9 (`Python`). Не закрыта: 16 (модули ещё длиннее; хвост handoff). Таблица выше.

### 2. Пустой CSRF и мутация макросов

Без мутации на странице с формами токены непустые. Мутация «убрать `with context`» роняет `test_every_page_renders_for_admin` на обеих локалях: шапка даёт токен, формы `<main>` — пустые. Третий красный — сохранение токеном из формы страницы. Тест умеет провалиться на том же дефекте, что нашёл UI-прогон.

### 3. `SafeDir` и `install_certificate`

Каталоги `requests`, `requests-done`, `tls-upload`, `tls` открываются дескриптором; файл — `openat` + `O_NOFOLLOW`; запись — временный файл `O_EXCL`, `fchown` на владельца каталога, `renameat`. Сертификат: лимит `MAX_PEM`, отказ без `str(exc)`. `_write_secret` пишет `/etc/mkmg/ad.secret`: каталог `root:mkmg 750`, `mkmg` туда файл не подменит. Другого пути, где root читает или пишет файл по строке внутри каталога, которым владеет `mkmg`, в `run-requests` / `install_certificate` не видно. Остаток: FIFO без `O_NONBLOCK`; `mkdir`/`exists` до дескриптора; Windows-fallback без `dir_fd` (бой — Linux). Symlink-тест на этой ОС skipped; стендовый сценарий — только из CHANGELOG.

### 4. Троттлинг портала

Регистр и крайние пробелы не обходят lock. Рост памяти ограничен 10000 ключами, сброс снимает чужие блокировки. SAM и UPN одной учётки — два бюджета попыток. Неизвестный логин вызывает bind на `@invalid`, не на UPN существующего владельца.

### 5. Переводы ошибок

Типичные отказы правила/пароля/числа на ru русские. LDAP, личный список, дубль группы, текст валидатора, YAML — английские фразы. Тест каталога видит новые msgid `SettingError` (мутация «Enter a number»). `ListError` и f-string извлечение не берёт.

### 6. Гейт

`verify.ps1` зелёный, 233 passed / 1 skipped. `bash -n` трёх скриптов — 0. `graphify.ps1 update .` выполнен. Стендовый `verify.sh` Cursor не запускал.

---

Итог раунда 2: **0 критично / 2 важно / 4 мелочь**. Раунд 1: 7 важно закрыты не все (4 и 5 — частично).

✅ Проверено автоматически: ruff чисто; pytest 233 passed, 1 skipped; мутации CSRF 3 / вирус портала 1 / исходящие списки 1 / каталог 1 / троттлинг 1; `bash -n` = 0; локальные прогоны троттлинга (SAM/UPN, сброс 10001, `@invalid`) и ru-ошибок форм.

👀 Требует ручной проверки: стенд (Cursor не заходил); UI глазами; hang root на FIFO; symlink-тест на Linux. Приёмка — человек.

---

# REVIEW: этап 5 (консоль), раунд 3

Исполнитель: Cursor (проверяющий). Автор кода: Claude.
ТЗ: `docs/cursor/TASK-cursor-review-stage5-round3.md`.
Предмет: коммит `a0496b5` (diff от `93194a5`) на `feature/stage5-console`. `HEAD` на момент проверки = `bdb1f90` (коммит ТЗ).
Время: 20.12.2026, 05:37 МСК.
Раунды 1–2 выше не менялись. Код не правился. Мутации — в рабочем дереве, затем `git checkout -- <файл>`. Коммит не делался, стенд не трогался. Дописан только этот раздел.

## Команды и сырые числа

- `git status` на старте и после отката мутаций: чисто. `git diff 93194a5...a0496b5 --shortstat`: **19** файлов, **330** insertions, **267** deletions.
- `tools\verify.ps1`: ruff «All checks passed»; pytest **234 passed, 1 skipped** (symlink — только POSIX), 1 warning (`StarletteDeprecationWarning`), 62.88 с; `VERIFY: OK`. Совпало с CHANGELOG/REPORT (234 + 1 Linux). После отката мутаций: `test_portal_sign_in_is_throttled`, `test_every_interface_string_has_russian`, `test_russian_list_error` — **3 passed**.
- `"C:\Program Files\Git\bin\bash.exe" -n scripts/install.sh` → **0**; `uninstall.sh` → **0**; `verify.sh` → **0**.
- Мутации (правка → pytest → `git checkout --`):
  1. Ключ троттлинга снова введённое `name` вместо `owner.dn` → **1 failed**. Упал `test_portal_sign_in_is_throttled`: после 5 неудач SAM верный пароль по UPN дал не 401 (клиент довёл редирект до 200).
  2. Пустой `msgstr` у `"Enter an address (user@example.org), a domain (example.org) or *.example.org"` (строка из `N_`) → **2 failed**. Упали `test_every_interface_string_has_russian` (строка в `missing`) и `test_russian_list_error` (на ru нет «Укажите адрес»).
- Локально (не стенд), без записи в репозиторий:
  - `portal_owner`: `claude-user`, `claude-user@example.local`, `CLAUDE-USER`, `  claude-user  ` → один `dn`; `u@example.local` и `alias@example.local` → `None`.
  - вход портала верным паролем по `u@example.local` и `alias@example.local` → **401**.
  - 5 неудач SAM: ключ словаря `cn=claude user,ou=users,dc=example,dc=local`; SAM / UPN / `CLAUDE-USER` с верным паролем → **401**, bind не вызывался. 5 неудач UPN, затем SAM с верным паролем → **401**.
  - 5 неудач по `u@example.local`: ключ `u@example.local`; затем SAM с верным паролем → **303** `/portal`.
  - после lock SAM поток `LIMIT+5` чужих имён: `locked(dn)=True`, ключ на месте, SAM и UPN с верным паролем → **401**; `len(_fails)=5005` (вычищены просроченные, lock не снят).
  - извлечение Babel видит строки `N_`: адрес списка, «A group named {name} already exists», «Invalid value: check the format described under the field», `Python`. В `.po` **593** строки `msgid`; `all_msgids` **592**, missing **0**.
  - ru LDAP `ad.servers=not a host!!!`, фильтр `mail=*`, реле-домен, next hop `10.0.0.5:25`: поле `Недопустимое значение: проверьте формат по пояснению под полем`; в тексте ошибки нет `expected host` / `not a domain name` / `expected [host]`.
  - ru список `not an address` → `Укажите адрес (user@example.org), домен (example.org) или *.example.org`.
  - ru дубль группы `blocklist` → `Группа blocklist уже есть`.
  - ru приоритет 500 → `приоритет — число от 0 до 100`; пустой тип объекта → `выберите тип объекта`.
  - ru YAML `[` → `Не сохранено: not valid YAML: while parsing a flow node…`; удаление используемой `blocklist` → `Не сохранено: group 'blocklist' is used by rules: Blocklist`.
  - ru `/admin`: подпись `Python` (в каталоге msgstr тоже `Python`).
  - `requests` заменён обычным файлом: `run_all` → **0**, stderr `request queue not processed: … is not a plain directory`, исключения нет. Симлинк каталога на этой машине не создался (`WinError 1314`). `requests-done` как обычный файл: `mkdir` → `FileExistsError`, до `try`/`SafeDir`.
- Каталог / модули: `auth.py` **349**, `pages_filter.py` **320**, `pages_session.py` **239**, `rootreq.py` **283**. `ListError` после `__init__` оставляет мёртвый `pass`.
- `alert(`/`confirm(`/`prompt(` в `src/gw` — пусто. Нейтральный пример `10.0.0.5` в отказе next hop на этот прогон в текст ошибки не попал (рамка без `{problem}`).
- Стенд Cursor не открывал. 93/93 и сценарии FIFO/ссылки из CHANGELOG/`verify.sh` — без SSH. `O_NOFOLLOW` на этой машине нет; тест symlink skipped. WSL нет.
- В конце ТЗ: `tools\graphify.ps1 update .` → граф **1679** узлов.

## Закрытие находок раунда 2

| № | r2 | Статус | Доказательство |
| --- | --- | --- | --- |
| 1 | троттлинг: SAM≠UPN и сброс словаря | **закрыто** | ключ `owner.dn` (`pages_session.py:197-198`); 5 неудач SAM держат UPN; поток `LIMIT+5` lock не снимает. Мутация ключа → `name` роняет тест. Адрес ящика в ключ не входит — находка 1 этого раунда (комментарий и CHANGELOG шире `portal_owner`). |
| 2 | английские фразы в ошибках форм | **частично** | LDAP, список, дубль группы, валидаторы на ru без английских фраз отказа (прогон выше). YAML и «группа используется правилами» по-прежнему с английским хвостом. См. находку 2. |
| 3 | `Python` без `_()` | **закрыто** | `admin.html:11` — `{{ _("Python") }}`; в `.po` есть msgid. Имя языка исполнения оставлено `Python`, как допускал r2. |
| 4 | `SafeDir.read` без `O_NONBLOCK` | **закрыто** по коду | `rootreq.py:168` открывает с `O_NONBLOCK`; нерегулярный файл — `RequestError`. В `verify.sh` добавлен сценарий FIFO. Живой hang на этой ОС Cursor не гонял. |
| 5 | ссылка вместо каталога очереди роняет oneshot | **закрыто** для `requests` | `SafeDir` в `try`; отказ в stderr, `return 0` (`rootreq.py:242-246`). Прогон: `requests` = файл, без падения. Остаток `requests-done` — находка 3. |
| 6 | числа CHANGELOG/handoff | **частично** | CHANGELOG: каталог 593, тесты 234, гейт 93. Handoff: тесты 234, гейт 93, `auth.py` ~350. Хвост: подвал REPORT всё ещё «pytest 233» / «92/92»; таблица handoff — «раунд 2». |

## Находки раунда 3

### критично

Нет. Письмо на разобранных путях не теряется. Обход lock портала сменой SAM↔UPN закрыт тестом, который краснеет при ключе `name`.

### важно

Нет.

### мелочь

1. **Комментарий и CHANGELOG обещают один счётчик и для адреса ящика; `portal_owner` адрес не ищет**  
   `src/gw/web/pages_session.py:197-198`, `src/gw/web/auth.py:266-271`, `CHANGELOG.md` (ревью r2)  
   Суть: ТЗ п. 2 — «SAM / UPN / адресом одной учётки — один счётчик». Ключ — `owner.dn`, только если имя нашлось как SAM или UPN. Почтовый адрес и алиас, отличные от UPN, дают `owner is None`: вход с верным паролем **401**, 5 неудач по адресу пишутся в отдельный ключ и SAM не запирают. Обхода блокировки SAM/UPN через адрес нет: адрес в портал не пускает. ADR-0013 п. 6 — «вход логином AD»; подпись формы — «Windows (domain) account».  
   Доказано: прогон выше.  
   Предлагаю: либо искать владельца ещё по `ad_addresses`, либо убрать «адрес» из комментария, CHANGELOG и формулировки счётчика.

2. **На ru у импорта YAML и удаления используемой группы остаётся английский хвост**  
   `src/gw/rules/store.py:110`, `src/gw/rules/edit.py:156`, `src/gw/web/labels.py:106-107`  
   Суть: хвост находки 2 раунда 2 и хвост handoff. Рамка «Не сохранено:» русская, дальше `not valid YAML: …` / `group 'blocklist' is used by rules: …`. Babel f-string не извлекает. Типичные формы из ТЗ п. 3 уже русские.  
   Доказано: POST ru, тексты выше.  
   Предлагаю: msgid/`ui` как у дубля группы; тест ru без `not valid YAML` / `used by rules`.

3. **`requests-done` как не-каталог по-прежнему роняет `run_all` до обработчика**  
   `src/gw/rootreq.py:238`  
   Суть: `done_path.mkdir(...)` стоит до `try`. Если путь занят файлом, `FileExistsError` не переводится в отказ stderr. Очередь `requests` этим коммитом закрыта. Почта этим путём не идёт.  
   Доказано: локально `requests-done` = файл → `FileExistsError`.  
   Предлагаю: `mkdir` внутрь того же `try`, что открывает `SafeDir`.

4. **Подвал REPORT и строка Cursor в handoff не совпадают со срезом**  
   `docs/agent_reports/stage5/REPORT.md` (последний абзац: pytest 233, стенд 92/92), `docs/handoff/CURRENT.md` (таблица: «раунд 2»)  
   Тело REPORT уже 234 / 93. На работу консоли не влияет.  
   Предлагаю: поправить две строки.

## Разбор по пунктам ТЗ

### 1. Находки раунда 2

Закрыты: 1 (SAM/UPN и переполнение), 3, 4 (код), 5 (каталог `requests`). Частично: 2 (четыре формы ТЗ — да; YAML и used-group — нет), 6 (CHANGELOG и срез handoff — да; подвал REPORT и таблица агентов — нет). Таблица выше.

### 2. Троттлинг портала

Ключ известной учётки — `owner.dn`. SAM и UPN делят счётчик; регистр и пробелы ключ не обходят. Переполнение вычищает записи с `until <= now`, действующий lock остаётся. Мутация «ключ снова `name`» роняет тест на шаге UPN. Адрес ящика, не равный UPN, к учётке не сводится (находка 1). Неизвестный логин по-прежнему bind на `@invalid` (тест `test_portal_login_by_ad_and_only_own_items`).

### 3. Переводы

`N_` в `gw.i18n` и в keywords `tests/test_i18n.py`. Пустой перевод строки списка роняет тест каталога. На ru ошибки LDAP, личного списка, дубля группы и валидаторов — русские рамки без английских фраз отказа. YAML и used-group — находка 2.

### 4. `rootreq`

`SafeDir.read` открывает с `O_NONBLOCK`. `requests` не каталог: отказ, причина в stderr, процесс не падает. Симлинк каталога на Windows Cursor не создал; по коду `lstat` не `S_ISDIR` → тот же `RequestError`. FIFO на стенде — только сценарий `verify.sh`, Cursor не запускал. `requests-done` — находка 3.

### 5. Регресс

`verify.ps1` зелёный, 234 passed / 1 skipped. `bash -n` трёх скриптов — 0. `graphify.ps1 update .` выполнен. Стендовый `verify.sh` Cursor не запускал.

---

Итог раунда 3: **0 критично / 0 важно / 4 мелочь**. Раунд 2: важно 1 закрыто по SAM/UPN и переполнению; важно 2 — ядро закрыто, хвост мелочь.

✅ Проверено автоматически: ruff чисто; pytest 234 passed, 1 skipped; мутации ключ троттлинга 1 / пустой перевод `N_` 2; `bash -n` = 0; локальные прогоны SAM/UPN/адреса, spray LIMIT+5, ru-ошибок LDAP/списка/дубля/валидаторов, `requests` = файл.

👀 Требует ручной проверки: стенд (Cursor не заходил) — FIFO и ссылка в очереди root, вход HTTPS; UI глазами; симлинк каталога `requests` на Linux. Приёмка — человек.


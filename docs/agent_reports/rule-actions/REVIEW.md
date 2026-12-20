# REVIEW: действия правил (ADR-0017) и исправления после user testing

Исполнитель: Cursor (проверяющий, CLAUDE.md §26). Автор кода: Claude.
ТЗ: `docs/cursor/TASK-cursor-review-rule-actions.md`.
Предмет: ветка `feature/rule-actions`, коммиты после `e3dabc5`: `c251c82`, `24b433e`, `fd8cd36`; ADR-0017 в `main` (`759ce5b`). `HEAD` = `ab8e9bc`.
Время: 20.12.2026, 17:50 МСК.
Код не правился. Мутации — правка на месте и `git checkout --` сразу после прогона. Коммит не делался. Писем на лабе не слали. Синтетика `cursor-` создана в консоли и удалена в том же шаге.

Дерево на старте: чистое, кроме `docs/agent_reports/user-testing/shots/`. После мутаций снова чистое, кроме этого каталога и настоящего отчёта.

## Команды и сырые числа

- pytest: `C:\Code\MKMG\.venv`, `PYTHONPATH=src`: **323 passed, 3 skipped**, 79.42 с (повтор после мутаций: **323 passed, 3 skipped**, 79.54 с). Совпало с CHANGELOG (323). `tests/test_rule_actions.py`: **25** собрано. Пропуски: POSIX.
- ruff (`src tests`): All checks passed.
- Мутации (каждая — правка → целевой pytest → откат файла):
  1. `dispatch.destination`: вместо `raise RuntimeError` поставить `route = None` → `test_route_to_a_host_removed_from_the_list_waits_in_the_queue` **1 failed** (`rc == 0`, не 75).
  2. `postfix.header_checks`: убрать последнюю строку HOLD → `test_delivery_hosts_validated_and_rendered_as_filter` **1 failed**.
  3. `filter.add_headers`: `skipping = False` → `test_route_header_from_outside_never_reaches_postfix` **1 failed**.
  4. `engine.check_actions`: снять защиту `PROTECTED_HEADERS` / `x-mkmg-` → **4 failed, 7 passed** (`test_bad_new_actions_are_refused` From / content-type / X-MKMG-ID; редактор From дал не 400).
  5. `dispatch`: `report = list(blocked)` → `test_block_bounce_drop_reports` **2 failed, 2 passed** (`block-off` и `drop-on` получили NDR).
  6. `pages_admin._message_log`: снять замок `view_server` → `test_tracking_row_opens_the_log_below` **1 failed** (роль без `view_server` вызвала journalctl). Тест замка теперь умеет краснеть.
- Локально (TestClient / sqlite, не лаба), без записи в репозиторий:
  - `destination`: имя из правила `cursor-relay` находится при записи настройки `Cursor-Relay=[…]`; `Cursor-Relay` и ` cursor-relay` в действии → `RuntimeError`; нет имени в списке → `RuntimeError`. Разбор `mail.delivery_hosts` кладёт ключи в нижний регистр; узел с MX (`mxhost=mx.example.local`) хранится без скобок.
  - `header_checks`: FILTER только для имён списка; последняя строка `/^X-MKMG-Route:/ HOLD`. MX-узел → `FILTER relay:mx.example.local`.
  - Подложенный `X-MKMG-Route` (обычный, нижний регистр, сложенный, пробел перед `:`, продолжение табом) после фильтра в доставленном теле **нет**.
  - YAML `mkmg`-путь `store.import_rules`: `header_remove: From` отвергнут; `Content-ID` **принят** и на доставке заголовок снят.
  - `block`/`bounce`/`drop` × `rules.ndr_on_block` on/off: отчётов **0 / 1 / 1 / 0 / 0 / 1**, статус всегда `blocked`, в sink-имитации доставок **0**.
  - redirect, два получателя, правило только на `u@…`: первая попытка — redirect `u` прошёл, вторая группа (`v`) → sendmail 75; статусы `delivered` / `deferred`; `actions_log` одна строка `u → cursor-review@…`. Повтор: доставлено только `v@…`, redirect повторно не слался.
  - route на узел не из списка: rc **75**, доставок **0**, статус `deferred`, outcome `deferred`.
  - `tag:` + 24 символа = **28**; `route:` + 24 = **30**; оба значения принимаются (`rule_hits.action` — 32).
  - Последний `redirect`/`route` в цепочке побеждает: ушло на `two@example.local` с `X-MKMG-Route: h2`.
  - notify `__RCPT__`: первая попытка 75 на втором уведомлении; повтор шлёт только второго получателя, затем доставку.
  - Сохранение правила с `header_remove=From`: **400**. Новое правило: поля `header_remove` / `subject_tag` / `tag` / `final` **пустые**. Правка существующего: поля откатились к сохранённым (`X-Mailer`, `[OLD]`, `oldtag`, `drop`), введённые `From` / `[NEW]` / `newtag` / `bounce` не показаны.
  - Русский отказ: `Не сохранено: cursor-keep-ru: header_remove: From, To, Cc, Date, Message-ID, MIME, Content-* and X-MKMG-* stay` — каталог `messages.po:2617` не используется из-за префикса имени правила (`engine.py:203`).
  - Карточка после локальной доставки с redirect: подпись «Sent to another recipient» / «Change recipient» есть, адреса назначения `cursor-review@example.local` на странице **нет**.
  - `smtp.banner`: до записи `is_default` True; запись того же `ESMTP` → `is_default` True; `ESMTP ready` → False.
- Лаба, консоль, вход без пароля, Playwright Chromium. Браузерных `alert`/`confirm`/`prompt`: **0**. `mail.delivery_hosts` до прогона и после: `""`. Правил `cursor-`: **0**. Очередь пустая. `header_checks` после уборки: только HOLD для `X-MKMG-Route`.
- Гейт `scripts/verify.sh` Cursor не гонял (ТЗ: писем на лабе не слать). Число 126/126 — из CHANGELOG строителя, без повторного прогона.
- `tools\graphify.ps1 update .` → **2271** узлов, **5144** рёбер.

Сверка с ТЗ, особое внимание:

1. Узел не в `mail.delivery_hosts` → исключение → фильтр 75, статус `deferred`. Регистр имени в настройке не мешает поиску. Пробел/чужой регистр в действии правила валидатор не пропускает; если бы попали — 75, не обычный путь. MX-узел в списке допустим.
2. FILTER только для имён списка, последняя строка HOLD. `X-MKMG-*` снаружи фильтр снимает, в том числе сложенный заголовок и другой регистр.
3. Redirect: исходные получатели `delivered`, в `actions_log` кто → куда. Ретрай после 75 на второй группе первую группу не повторяет.
4. `block` / `bounce` / `drop` — таблица ADR п. 3; `drop` без отчёта, статус «заблокировано».
5. `From` нельзя удалить ни формой, ни YAML. `Content-ID` / `Content-Language` — можно (находка 3).
6. Метка и `route:<имя>` при допустимых значениях в 32 символа укладываются.

Исправления `c251c82` на лабе: окно строки таблицы при ошибке открыто, введённое на месте; фильтр результата содержит «Passed without checks» и «Split by recipient»; на вкладке приветствия у `ESMTP` нет плашки «changed from default»; на сводке службы подписаны `running`. Вкладка Administration → Services по-прежнему показывает `active` (мелочь 2).

---

## Находки

Критических находок нет. На разобранных отказах письмо не пропадает без следа: нет узла в списке → 75 и очередь; неизвестный `X-MKMG-Route` после повторной подачи → HOLD; подложенный заголовок снимается до Postfix.

### важно

1. **Отказ сохранения правила стирает введённые действия**  
   `src/gw/web/pages_filter.py:329-335`. После `RuleError` в форму кладутся `_rule_form(current)` и поля `parse_rule` кроме `actions`. У нового правила действия пустые; у существующего — последние сохранённые. ТЗ: «отказ с понятным текстом, введённое не теряется». Лаба: правило `cursor-ra`, в форме `From` / `[keep]` / `keeptag`, после 400 снова `X-Mailer` / `[cursor]` / `cursor-ra`. Локально то же для нового правила: все поля действий пустые. Данные в БД не портятся. Тест `tests/test_rule_actions.py:210-212` проверяет только код 400. Предложение: при ошибке подставлять разобранные поля формы (`parse_rule` / сырой POST), не `_rule_form(current)`.

2. **Русский отказ `header_remove: From` — технический английский**  
   `src/gw/rules/engine.py:201-203` оборачивает ошибку как `{имя правила}: {текст}`. `labels.error` (`src/gw/web/labels.py:194-198`) ищет перевод полной строки; в каталоге есть только текст без имени (`messages.po:2617-2618`). Лаба, язык ru: `Не сохранено: cursor-ra: header_remove: From, To, Cc, Date, Message-ID, MIME, Content-* and X-MKMG-* stay`. ТЗ: понятный текст; CLAUDE.md §21: строка интерфейса на обоих языках. Предложение: не клеить имя в msgid, либо переводить внутренний `RuleError` и добавлять имя отдельно; для отказа дать `ui=`.

3. **`Content-*` защищены не все, вопреки ADR-0017 п. 1**  
   `src/gw/rules/engine.py:35-36`: в `PROTECTED_HEADERS` только `content-type`, `content-transfer-encoding`, `content-disposition`. ADR: нельзя удалить `Content-*`. Текст отказа и подсказка редактора тоже говорят `Content-*`. Локально: `check_actions` и YAML принимают `Content-ID` и `Content-Language`; доставка снимает `Content-ID`. Письмо из-за этого не теряется, но правило ADR не выполнено. Тесты проверяют `From`, `content-type`, `X-MKMG-ID`. Предложение: запретить любое имя с префиксом `content-` (как уже сделано для `x-mkmg-`); добавить `Content-ID` в отказной тест и в YAML.

4. **В карточке письма нет адреса, куда ушёл redirect**  
   ADR-0017 п. 2 и CHANGELOG: в карточке видно «кто → куда». Запись есть: `dispatch.py:160-162` кладёт адрес в `actions_log.detail`. Шаблон `src/gw/web/templates/tracking_detail.html:36` показывает время, кто, подпись действия и исходного получателя; `a.detail` не выводится. Локально после redirect адрес назначения на `/tracking/<gw_id>` отсутствует. На лабе писем с redirect не создавали (почту не слали). Предложение: вывести `detail` в строке действия (для `redirect` — адрес назначения).

### мелочь

5. **Описание «Remove header» в объектах действий неполное** — `src/gw/web/pages_objects.py:77`: «not From, To, Date». В редакторе и в ADR список шире (Cc, Message-ID, MIME, Content-*). На лабе на `/objects/action` видна эта короткая фраза.

6. **Вкладка Administration → Services показывает сырой `active`** — `src/gw/web/templates/admin.html:24`. Сводка и вкладка Status уже берут `service_label` (`admin.html:15`, `dashboard.html:37`). Лаба: столбец State = `active` у всех служб. Хвост находки user testing про подписи служб закрыт не везде.

7. **`docs/SKELETON.md:123`**: «`docs/adr/README.md` — 0001…0016». ADR-0017 лежит в `main`, в карте не назван. На ветке файла `docs/adr/0017.md` нет (он влит в `main` отдельно).

8. **Гейт drop не проверяет отсутствие отчёта** — `scripts/verify.sh:488-491`: нет файла в sink и статус `blocked`. Подпись проверки говорит «no report», поиск NDR в sink/журнале не делается. Юнит-тест отчёт ловит.

9. **Вступление списка правил не называет bounce/drop** — `src/gw/web/templates/rules.html:4`: «final action (accept, block, quarantine)». Новые финалы в списке и редакторе уже есть.

10. **Нет автотеста ретрая redirect после частичной доставки.** Поведение на локальной пробе верное (п. 3 сверки). Тест `test_redirect_delivers_to_the_new_address_only` гоняет одну успешную попытку.

Путь письма в просмотренных местах с ADR сходится: неизвестный узел не уходит обычным путём; HOLD страхует имя, которого нет в FILTER; `drop`/`bounce`/`block` совпали с таблицей на локальном прогоне. Консоль: новые поля en/ru на месте, объекты действий без сырых кодов, поиск по несуществующей метке даёт «Nothing found.», список правил подписывает действия словами.

---

## Сценарии лабы

| № | Сценарий | Ожидание | Факт | |
| --- | --- | --- | --- | --- |
| 1 | Узлы доставки: создать `cursor-relay` → `10.0.0.5`, изменить, удалить | Строка появляется, правится, исчезает | Создан (`10.0.0.5`, порт 25), изменён (порт 2525, комментарий `cursor-comment`), удалён; в конце список пуст, настройка `""` | ✅ |
| 2 | Новое правило: поля, en/ru, `cursor-ra`, повторное открытие, выключить, удалить | Поля видны, значения на месте, правило снимается | Все новые подписи en и ru есть; сохранено; повторно `[cursor]` / `X-Mailer` / `cursor-ra` / bounce; список: «Remove header… Tag the subject… Tag… Bounce…»; выключено; удалено | ✅ |
| 3 | Удалить заголовок `From` | Отказ, понятный текст, введённое на месте | Отказ 400 есть; текст на ru технический (находка 2); поля откатились к сохранённым (находка 1) | ❌ |
| 4 | Центр отслеживания: поле «Метка», поиск несуществующей | Поле есть, пусто | Поле Tag есть; `no-such-cursor-tag` → «Nothing found.» | ✅ |
| 5 | Карточка письма и объекты действий без сырых кодов | Нет `subject_tag`, `route:`, `redirect` | Карточка `gw-01ma8p12xts0mxbyfya9f3`: проверки и «Disclaimer» словами; объекты — человеческие имена. Адрес redirect на лабе не проверялся (писем не слали); локально адрес на карточке не показан (находка 4) | ✅ |

Дополнительно на лабе: неверное имя узла `Bad Name` → окно Create открыто, значение на месте (исправление `c251c82`).

Остаток `cursor-` после уборки: правила **0**, `mail.delivery_hosts` пусто, комментарии узлов пусто. Язык консоли возвращён на English.

Сводка сценариев ТЗ: **4 ✅ / 1 ❌**. Находки: критично **0**, важно **4**, мелочь **6**. pytest **323** passed / **0** failed / **3** skipped. ruff чисто.

✅ Проверено автоматически: pytest 323/3; ruff; шесть мутаций (все целевые тесты красные); локальные пробы route/redirect/заголовков/bounce-drop/карточки; браузерные сценарии на лабе; остаток `cursor-` = 0.

👀 Требует ручной проверки: на карточке живого письма с redirect — виден ли адрес «куда» (сейчас в шаблоне нет `detail`); глазами владельца — русский отказ `From` и сохранение полей после ошибки.

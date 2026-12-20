# REVIEW: модель спама в вебе и порт обучения (ADR-0018)

Исполнитель: Cursor (проверяющий, CLAUDE.md §26). Автор кода: Claude.
ТЗ: `docs/cursor/TASK-cursor-review-model-web.md`.
Предмет: `C:\Code\MKMG`, ветка `feature/model-web`. Коммиты после `553d542`: `9581c45`, `c1566e1`, `1d8ba12`, `76b4c74`, `f8a8989`. `HEAD` = `f8a8989`. Diff: 31 файл, +1375/−45.
Время: 20.12.2026, 21:02 МСК.
Код не правился. Коммит не делался. На лабе ничего не включали и не сохраняли (язык консоли на время просмотра ru → обратно en). Гейт `scripts/verify.sh` Cursor не гонял (письма на лабе). Писем не слали.

Дерево на старте: только чужие `docs/agent_reports/user-testing/shots/`. После проверки в репозитории — этот отчёт.

## Команды и сырые числа

- pytest: `C:\Code\MKMG\.venv`, `PYTHONPATH=C:\Code\MKMG\src`: **343 passed, 3 skipped**, 92.50 с. Совпало с CHANGELOG (343). `tests/test_model_web.py`: **10 passed**.
- ruff (`src tests`): All checks passed.
- Хэши лабы и ветки совпали: `manage.py` `c0d361f6…`, `learn.py` `7b311913…`, `pages_model.py` `d9c3deda…`, `postfix.py` `52bb2f4c…`, `firewall.py` `99a6e903…`, `dispatch.py` `50cda6ea…`, `objects.py` `b6fba880…`. На лабе выложен этот код.
- Локально (sqlite / TestClient), без записи в репозиторий:
  - стартовый YAML: `model_score` **нет**. `_verdicts` без флага модель не отдаёт; `error` и spam без score — тоже. Правило `model_score ≥ 0.9` + always-spam: influence+shadow → доставок **0**; сломанная модель (`_load` → ValueError) → rc **0**, доставок **1**.
  - `ham` с вероятностью 0.45 при `min: 0.4` срабатывает (объект про вероятность, не про ярлык spam/ham).
  - битый `candidate.json` → `apply_candidate` `JSONDecodeError`, `model.json` не менялся. Нет кандидата / нет prev → `FileNotFoundError`.
  - порт включён, `learn.networks` пусто → в cidr только комментарий, слушатель 2525, `content_filter=mkmg-learn:learn`. `learn.port` 8006 и 2526 реестр принимает.
  - `sample_of`: `message/rfc822` берёт вложение; `.eml` как `application/octet-stream` оставляет внешнее письмо. Метка `port`: в features нет текста/темы/адреса; ключи `bias`, `dir:in`, `size_log`, `mime:ok`, `antivirus:clean`, `sa_score`, `sa:TEST`.
  - `cmd_learn` (поддельный syslog): порт выкл. → **0**, меток **0**; `CheckUnavailable` → **75**; прочее исключение → **75**.
  - firewall: `remove` с кодом 1 всё равно снимает state-файл и пишет `closed 2525/tcp`. `--reload` в вызовах нет.
  - консоль: admin GET model/learn **200**; `model.path` на вкладках нет. audit/helpdesk POST train/forget **403**; qmanager GET model **403**; POST train без CSRF **403**. Форма «Train now»: токен **пустой** (на странице 9 полей csrf, из них **1** пустое). POST с токеном формы → **403**; POST с токеном из шапки → **303** `ok=requested`. audit после forget: действие `model.forget`, объект `port`.
  - ru (TestClient): «Состояние модели», «Обучить сейчас», «Порт обучения», «Пусто — никому», «Вероятность по модели не ниже». Сырых `model_only` / `Train now` нет.
  - `mkmg rules test` зовёт `_verdicts(results)` без флага — ключ только `spam`.
- Лаба, консоль, вход без пароля. Настройки до и после: `learn.enabled` off, `learn.networks` пусто, `model.shadow` off, `model.influence` off. Порт 2525 не слушает. firewalld: `25/tcp 26/tcp 2201-2203/tcp 8006/tcp 8443/tcp 8444/tcp` — порта обучения нет. Соседи 8006/8443/443 живы. `alert`/`confirm`/`prompt` в HTML: **0**.
  - curl с сессией: `/config/spam?tab=model` **200**, «Model state», «Train now», «No model yet»; поле Model file нет. `/config/spam?tab=learn` **200**, Learning port Off, порт 2525, «Who may send…», «Empty: nobody». `/objects/what/4` **200**, в списке типов `model_score` / «Model probability of spam at least». Форму не сохраняли.
  - ru на лабе: «Состояние модели», «Обучить сейчас», «Порт обучения», «Пусто — никому», тип объекта по-русски. Затем язык admin возвращён на en.
  - headless Edge с рабочей машины открыл консоль (плашка лабы, вкладки Model и Learning Port на месте, форма What Objects группы broken-mime). Query `?tab=` headless Edge отбрасывает — содержимое вкладок Model/Learn снято HTML curl, не скриншотом этих вкладок. Кнопку Train не нажимали (и с пустым CSRF она дала бы 403).
- Гейт: в скрипте после `journalctl` стоит `grep -c` (строки 498–499, 577–578). Число 140/140 — из CHANGELOG строителя, Cursor не повторял.
- `graphify query` по `model_score` / `_verdicts` / `shadow`. `update .` в конце ТЗ: **2408** узлов, **5509** рёбер.

Сверка с ТЗ:

1. Объект модели попадает в факты только при `model.shadow = on` и `model.influence = on` и вердикте spam/ham со score. Ошибка модели — факта нет, доставка как без правила. Стартовый набор без `model_score`. Сама модель решение не принимает.
2. Кандидат пишется отдельно; `apply` читает файл через `logistic.load`; битый кандидат рабочую модель не меняет; `revert` возвращает prev. Root-задачи: `runuser -u mkmg -- mkmg model candidate|apply|revert`. `quarantine daily` ловит исключение обучения и всё равно выходит 0.
3. Пустой `learn.networks` — в cidr никого. Pipe `mkmg-learn` ничего не реинжектит. Текст в метку не пишется. Проверка недоступна / сбой → 75; порт выкл. → 0. firewall только add/remove; uninstall снимает `firewall-learn-port`.
4. Смотреть — `view_config`, кнопки — `edit_config`. Строки en/ru на вкладках есть. CSRF на кнопках модели **сломан** (критично 1). Аудит `model.forget` пишется, на странице сырой код (важно 2).
5. Проверки гейта по порту могут провалиться (слушать / 554 / sink / метка). Восстановление: learn settings + `postfix apply`, метки `port` с id > max, `last_train.json` если его не было. `candidate.json` гейт не убирает.

---

## Находки

Письмо из‑за пути 25/26 эта ветка не теряет: модель без правила судьбу не меняет; сломанная модель даёт `error` и обычные правила. Порт обучения по умолчанию выключен.

### критично

1. **Кнопки модели в браузере уходят с пустым CSRF**  
   `src/gw/web/templates/model_panel.html:1` — `{% from "macros.html" import csrf_field %}` без `with context`. Остальные шаблоны консоли импортируют макрос с `with context` (например `settings.html:2`). Поле `csrf` в макросе пустое. Лаба, HTML вкладки Model: у «Train now» `value=""`, у форм настроек на той же странице токен есть. Локально: POST `/config/model/train` с токеном формы → **403** (`StaleForm`); с токеном из шапки → **303**. Те же пустые поля будут у Apply / Go back / Delete labels.  
   Тест `tests/test_model_web.py:205-206` берёт токен через `csrf()`, а тот — первое поле на странице (шапка), не форму кнопки. `tests/test_console.py:19-28` вкладки `tab=model` / `tab=learn` не обходит, хотя `:97-99` как раз ловит пустой CSRF.  
   Предложение: импорт `csrf_field` в `model_panel.html` с `with context`; в тесте проверять токен именно формы `/config/model/train` и ответ **303**; добавить вкладки модели в `PAGES`.

### важно

2. **Аудит `model.forget` показывает сырые коды**  
   `src/gw/web/labels.py:11-38` не знает `model.forget` → на `/audit` действие `model.forget`. `audit_object` (`:153-160`) для этого действия отдаёт объект как есть: `port`. Локально после forget на странице аудита строка `model.forget` / `port`. ТЗ: без сырых кодов, в том числе `port`. На вкладке Model источник подписан «Learning port».  
   Предложение: подпись действия (en/ru) и объекта-источника через тот же словарь, что `SOURCE_NAMES`.

3. **Сбой `--remove-port` забывает открытый порт обучения**  
   `src/gw/mail/firewall.py:36-39`: код `firewall-cmd --remove-port` не проверяется, state-файл всё равно удаляется, в лог — `closed …`. Поддельный `run` с кодом 1: state исчез, заметка `firewall: closed 2525/tcp (no reload)`. Повторный apply порт уже не закроет; `uninstall.sh` читает тот же state. На общем стенде порт может остаться в firewalld.  
   Предложение: не снимать state и не писать «closed», пока оба remove не вернули 0; иначе ошибка в лог apply.

### мелочь

4. **Гейт «задача обучения» почти не может провалиться смыслом кнопки**  
   `scripts/verify.sh:553-554`: успех = ненулевой `last_train.json`. `train_candidate` пишет этот файл и при «мало меток»; код возврата `model candidate` не смотрится. Имя шага — «console task», запускается CLI. Предложение: проверять rc и что кнопка веба создаёт запрос `model-train` (после починки CSRF).

5. **Гейт не возвращает `candidate.json` и не сверяет firewall после restore**  
   `scripts/verify.sh:86-87`: `last_train.json` удаляется только если файла не было; `candidate.json` не трогается. После cleanup нет проверки, что порт firewall снова как до гейта. Сейчас на лабе кандидата нет, порт закрыт.

6. **`learn.port` не запрещает чужие порты шлюза**  
   `src/gw/settings/model_defs.py:92-98`: 1024…65535. Локально приняты 8006 и 2526 (консоль и sink лабы). Apply с занятым портом, скорее всего, откатится `postfix check`/reload — не проверялось на лабе. Предложение: отказ, если порт совпадает с 25/26/8006/8600/2526 и другими своими.

7. **`mkmg rules test` модель не видит**  
   `src/gw/cli_rules.py:104`: `_verdicts(results)` без флага; `run_checks` вердикт модели не считает. Сухой прогон правила с `model_score` всегда «не сработало». Предложение: тот же путь, что фильтр (shadow + influence).

8. **Подсказка объекта не говорит про `model.shadow`**  
   `src/gw/web/templates/group_edit.html:57`: срабатывает, только пока включено «The model may influence mail». ADR-0018 п. 3 требует ещё `model.shadow = on`. Код это соблюдает. Предложение: дописать в подсказку.

9. **Карта и реестр ADR отстали**  
   `docs/SKELETON.md:38` — `cli_model` всё ещё только `train/show`. `:81` — настройки модели без `model.influence` / `learn.*`. В эндпоинтах нет порта обучения. `:127` — «ADR 0001…0017». `docs/adr/README.md:22-24`: строка 0018 стоит после фразы «Новый ADR — следующий свободный номер».

10. **Тесты не закрывают часть отказов ТЗ**  
    `tests/test_model_web.py`: нет битого кандидата, нет `scheduled` при исключении внутри `quarantine daily`, нет `cmd_learn` 75/выкл., нет пустого `learn.networks` в отказе клиента, нет подписи аудита. Влияние+ошибка модели на доставку юнит не гоняет (проверка выше: доставлено).

11. **Пересылка `.eml` не как `message/rfc822`**  
    `src/gw/model/learn.py:32-37` берёт только `message/rfc822`. Вложение `application/octet-stream` с тем же письмом учит внешнюю обёртку. ADR говорит «переслано вложением»; для Outlook так часто и бывает. Гипотеза по клиентам, не прогон на лабе.

12. **`mkmg model train` по-прежнему пишет сразу в `model.path`**  
    `src/gw/cli_model.py:42-67`. Веб и расписание идут через кандидата. CLI этапа 7 обходит «Применить». ADR-0018 п. 6 CLI оставляет. Имеет смысл, чтобы `train` без `--out` тоже писал кандидата.

---

Итог раунда: **1 / 2 / 9**. Писем не слали, настройки модели и порта на лабе не меняли, гейт 140/140 не повторяли.

✅ Проверено автоматически: pytest 343 passed / 3 skipped; ruff чисто; локально — правило модели, сломанная модель, битый кандидат, learn 0/75, firewall remove, права 403, пустой CSRF формы Train (POST 403); лаба — код совпал с веткой, вкладки Model / Learning Port / What Objects по HTML, en/ru, порт 2525 закрыт, настройки off; graphify update (2408 узлов, 5509 рёбер).

👀 Требует ручной проверки: нажатие «Train now» / Apply в обычном браузере после починки CSRF; выбор типа «Вероятность по модели» в форме объекта (форму открывали, тип не выбирали и не сохраняли); живой отказ чужого клиента и проход образца — только если владелец разрешит гейт.

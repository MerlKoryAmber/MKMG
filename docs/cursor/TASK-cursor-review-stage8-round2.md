# ТЗ на проверку: этап 8, раунд 2 — MK MG

Проверяющий — Cursor (CLAUDE.md §26). Код не править (мутации — временно, вернуть), не коммитить, стенд не трогать.
Дописать раздел «Раунд 2» в `docs/agent_reports/stage8/REVIEW.md` (раунд 1 не менять): закрытие находок р1 таблицей,
новые находки «критично / важно / мелочь», `файл:строка`, доказательство; в конце ✅ / 👀.

## Предмет

Коммиты после `193a360` на `feature/stage8-hardening`.

## Что проверить

1. Важные р1:
   1. `scanners.mime`: `RecursionError` парсера → `broken TooDeep`, не исключение.
   2. `gw/mail/watchdog.py`: сигнал внутри `critical()` (сдача sendmail + отметка в `dispatch`, отправка + запись в
      `side`) откладывается до конца секции; вне секции — сразу. Предел Postfix = предел + 180 с (sendmail 120 с).
      Нет ли пути, где отложенный сигнал теряется и прогон висит (тогда остаётся предел Postfix).
   3. `install.sh`: второй `restorecon -R /var/lib/mkmg` после всех `install -d`.
   4. `backup._tar`: нет каталога-источника → ошибка, старые бэкапы не тронуты.
   5. `failtest.sh`: `dd` только при tmpfs `claude-failtest` на `$QDIR` (`findmnt`), иначе сценарий пропущен.
   6. `loadtest.sh`: код выхода 1 при потере/застрявшей очереди.
   7. `filter.time_limit_seconds` перенесён на Mail Proxy → Options (сохранение применяет Postfix).
2. Мелочи р1: 3 (положительный случай панели), 4 (AVC по `postfix_pipe_t` / `mkmg_var_lib_t`), 5 (sink в `mkmg.te`),
   6 (`tls-upload` в doctor), 7 (таймеры в README), 8 (SKELETON), 9 (REPORT). Мелочи 1–2 (исходящий broken MIME,
   сканеры после broken) — решение строителя: хвост в handoff; согласен ли.
3. Стенд после правок (числа строителя, Cursor не заходит): гейт 119/119, failtest 5/5 по 5 писем, предел Postfix 480 с.
4. Мутации: `critical()` не откладывает сигнал; `restorecon` в конце убран (только чтение) — что ловит.
5. pytest на `C:\Code\MKMG\.venv` + `PYTHONPATH=src`; `bash -n scripts/*.sh`; в конце `tools\graphify.ps1 update .`.

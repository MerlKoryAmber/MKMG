# ТЗ на проверку: этап 1b — MK MG

Проверяющий — Cursor. Код не править (мутации — временно, вернуть), не коммитить, стенд не трогать.
Отчёт — `docs/agent_reports/stage1b/REVIEW.md` (создать). Формат находки: **критично / важно / мелочь**, `файл:строка`, суть, чем доказано, что предлагаешь.

## Предмет

Ветка `feature/stage1b-receive` против `main` (`git diff main...feature/stage1b-receive`). Версия 0.2.0. Решения — ADR-0010 (и уточнение ADR-0002), PLAN.md §1.2, §6, §8 (1b), CLAUDE.md §21, §25, §27, §28, «Грабли».

## Что проверить

1. **Письмо не теряется** (главное). `src/gw/mail/filter.py`: любой путь ошибки → 75, без 0 и без 5xx/bounce-кодов; повтор той же очереди → тот же `gw_id`; `sendmail -G -i -f … -- …` сохраняет конверт (пустой отправитель!); заголовок `X-MKMG-ID` — снятие поддельного, не трогает тело. Что будет, если упал `sendmail`, БД, неверные аргументы.
2. **450 vs 550.** `src/gw/mail/policy.py`, `src/gw/mail/ad.py`: 550 только когда адреса нет в списке, выкачанном **после** первой попытки; устаревший/пустой список, лежащая БД, исключение → 450 (или 451 от Postfix). Защита выкачки (пусто, падение > `ad.sync_max_drop_percent`). Найди сценарий, где реальный ящик получит 550.
3. **Открытый релей.** `src/gw/mail/postfix.py`: на 25 нет `permit_mynetworks` в recipient-ограничениях; 26 только `mail.trusted_networks`; postscreen `permit_mynetworks`. Пустой next hop → `defer_transports`, наружу ничего. Синтаксис master.cf (`-o` с `$mkmg_out_recipient_restrictions`, pipe-аргументы `${recipient}`).
4. **`apply`**: бэкап, `postfix check`, восстановление, reload; права файлов.
5. **Настройки**: `settings/mail_defs.py`, `validators.py` — подпись/пояснение en+ru, единицы, диапазоны, валидаторы не пропускают то, что сломает main.cf (пробелы, `;`, переводы строк). Удалённая `ad.cache_ttl_seconds` — не ломает ли что-то.
6. **Секреты и site-данные**: нет доменов/IP/учёток стенда в коде, тестах, дефолтах (`ad.secret` вне git; `example.local`, `10.0.0.5` в примерах).
7. **install/uninstall** (`scripts/install.sh`, `uninstall.sh`): проверка портов 25/26/10040/2526, порядок (policy до postfix), откат релиза при провале health; `--test-sink` только явно; firewalld не тронут; uninstall не удаляет очередь Postfix. `bash -n`.
8. **Гейт** `scripts/verify.sh`: может ли каждая проверка провалиться; уборка синтетики (sink, очередь, БД, `ad_unknown`); восстановление `ad.servers` при падении посреди скрипта.
9. **CLI под root** (`cli.py` `DB_COMMANDS`, `cli_mail._as_service_user`): actor в аудите, коды возврата.
10. **Модули ≤ 300–400 строк**, строки UI — через каталог.

## Команды

- `powershell -NoProfile -ExecutionPolicy Bypass -File tools\verify.ps1` — сырые числа.
- Мутации (по одной, вернуть, после — снова verify): (а) в `policy.decide` поменять `last_ok > first` на `True`; (б) в `filter.run` вернуть `EX_OK` в ветке ошибки; (в) убрать `defer_transports` в `render_main`. Записать, сколько тестов упало.
- `bash -n scripts/*.sh`.
- `tools\graphify.ps1 query "..."` для навигации; в конце `tools\graphify.ps1 update .`.

## Итог

Секция с итогом: открыто критично / важно / мелочь; `✅ Проверено автоматически:` / `👀 Требует ручной проверки:` (стенд Cursor не трогает — сверяй с handoff: 27/27, мутация 24/27).
# ТЗ на проверку: этап 2 — MK MG

Проверяющий — Cursor. Код не править (мутации — временно, вернуть), не коммитить, стенд не трогать.
Отчёт — `docs/agent_reports/stage2/REVIEW.md` (создать). Находки: **критично / важно / мелочь**, `файл:строка`, суть, чем доказано, что предлагаешь.

## Предмет

Ветка `feature/stage2-checks` против `main` (`git diff main...feature/stage2-checks`), 0.3.0. Решения — ADR-0011, PLAN.md §1.2, §6, §8 (этап 2), CLAUDE.md «Грабли».

## Что проверить

1. **Письмо не теряется и не проходит как чистое.** `mail/filter.py`, `mail/checks.py`, `mail/scanners.py`: любой сбой проверки (сервис лежит, тайм-аут, кривой ответ clamd/spamd) → 75, не «clean»/«scored». Повтор — один набор вердиктов.
2. **Hold.** Вирус/битый MIME → `X-MKMG-Hold` → HOLD только через `mkmg-reinject` (master.cf: pickup `-o cleanup_service_name`); письмо снаружи с `X-MKMG-Hold`/`X-MKMG-*` ни на что не влияет (снимаются фильтром; на входе header_checks пусты). Может ли что-то уйти мимо фильтра?
3. **SPF** (`mail/spf.py`, `mail/policy.py`): 550 только на `fail` при `reject`; `temperror`/исключение → 450; один `Received-SPF` на письмо при нескольких RCPT; пропуск внутренних/белых сетей; порядок: решение по получателю раньше SPF.
4. **DKIM/DMARC**: соответствие ADR-0011 (DKIM из тестов SA; DMARC — явный `not_checked`).
5. **Протоколы**: INSTREAM (длины, завершающий 0), SPAMC (Content-length, разбор `Spam:` и SYMBOLS).
6. **MIME**: какие дефекты считаем «битым» — нет ли ложных срабатываний на обычных письмах (подумай о частых кривых, но доставляемых письмах).
7. **Конфиги** (`mail/services_conf.py`, `deploy/checks/clamd.conf`, юниты): только 127.0.0.1; `dns.mode forward` не пишет 127.* в forward-addr; `apply` — lint SA, перезапуск unbound только при изменении; freshclam (`PrivateMirror`, пустое зеркало → файл убран).
8. **install/uninstall/verify.sh**: пакеты, порты 5353/3310/783, ожидание clamd, cleanup (clamd/spamd поднимаются в trap, hold-письма удаляются), счёт 8+2.
9. **Настройки**: en+ru, дефолты, валидатор `https_url_or_empty`.
10. Секреты/IP стенда — нет; EICAR в репозитории не хранится целиком.

## Команды

- `powershell -NoProfile -ExecutionPolicy Bypass -File tools\verify.ps1` — сырые числа.
- Мутации (по одной, вернуть): (а) в `scanners.clamav` вернуть `Result("antivirus","clean")` при ответе с ERROR; (б) в `checks.hold_reason` убрать ветку MIME; (в) в `SpfChecker.decide` вернуть `None` на temperror. Сколько тестов упало.
- `bash -n scripts/*.sh`; `tools\graphify.ps1 query "..."`; в конце `tools\graphify.ps1 update .`.

## Итог

Открыто по серьёзности; `✅ Проверено автоматически:` / `👀 Требует ручной проверки:` (стенд Cursor не трогает — сверяй с handoff: 52/52, мутация 7 FAIL).
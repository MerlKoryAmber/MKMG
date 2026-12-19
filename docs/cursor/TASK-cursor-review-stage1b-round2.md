# ТЗ на проверку: этап 1b, раунд 2 — MK MG

Правила как в `TASK-cursor-review-stage1b.md`: код не править (мутации временно и вернуть), не коммитить, стенд не трогать. Итог — секция «Раунд 2» в `docs/agent_reports/stage1b/REVIEW.md`.

Предмет — последний коммит ветки `feature/stage1b-receive` (`git show HEAD`): ответ Claude на р.1 (таблица в REVIEW.md) и опции прежнего шлюза.

1. По каждой находке р.1: закрыта / частично / нет + `файл:строка`. №12 — согласен ли с обоснованием.
2. Новые настройки прежнего шлюза (`settings/mail_defs.py`, `mail/postfix.py`): соответствие pmg.conf (helotests, rejectunknown, rejectunknownsender, banner, smtputf8, max_smtpd_in/out, tlsheader, tlslog, dwarning, queue-lifetime, welcomelist DNSBL), en+ru, дефолты. Не открывает ли что-то релей или 5xx там, где нужен 4xx.
3. `scripts/verify.sh`: trap — что если упадёт посреди cleanup; `install.sh --open-firewall` / `uninstall.sh` — только `--add-port`/`--remove-port`, без reload.
4. `tools\verify.ps1` — сырые числа; мутация: в `render_main` поставить `permit_mynetworks` в начало `mkmg_in_recipient_restrictions` — ловят ли тесты.
5. Новые находки; итог по серьёзности; `✅` / `👀`. В конце `tools\graphify.ps1 update .`.
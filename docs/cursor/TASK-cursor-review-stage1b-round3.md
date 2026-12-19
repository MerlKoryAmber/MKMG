# ТЗ на проверку: этап 1b, раунд 3 — MK MG

Правила как в `TASK-cursor-review-stage1b.md`: код не править (мутации временно и вернуть), не коммитить, стенд не трогать. Итог — секция «Раунд 3» в `docs/agent_reports/stage1b/REVIEW.md`.

Предмет — последний `fix:` коммит ветки `feature/stage1b-receive` (`git log -1 --grep "р.2"`): ответ Claude на р.2 (в REVIEW.md).

1. По каждой находке р.2: закрыта / частично / нет + `файл:строка`.
2. `scripts/verify.sh`: trap EXIT/INT/TERM, однократный cleanup, «STAND NOT RESTORED». Локальный bash-опыт с INT/TERM.
3. `tools\verify.ps1` — сырые числа.
4. Новые находки; итог по серьёзности; `✅` / `👀`. В конце `tools\graphify.ps1 update .`.
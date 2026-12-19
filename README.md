# MK MG — почтовый шлюз

Пограничный почтовый шлюз на месте первого шлюза: приём SMTP, проверка получателя в AD, SpamAssassin/ClamAV/DNSBL/SPF/DKIM/DMARC, правила с явной областью применения, три карантина, исходящие, веб-консоль (английский по умолчанию, русский переключением).

Статус: **этап 1a** (каркас) — РЕАЛИЗОВАНО НО НЕ ПРИНЯТО. Есть: БД и миграции, реестр настроек с аудитом, CLI `mkmg`, `/health` на `127.0.0.1:8600`, install/uninstall. Приёма почты пока нет (1b).

## Разработка

```powershell
powershell -NoProfile -ExecutionPolicy Bypass -File tools\verify.ps1 -Setup
```

## Установка (AlmaLinux 10)

```bash
bash install.sh --wheel mkmg-<версия>-py3-none-any.whl   # из dist\mkmg-<версия> (tools\package.ps1) или scripts/ git-дерева
mkmg settings list --lang ru                              # от пользователя mkmg с env из /etc/mkmg/mkmg.env
```
Карта кода: [docs/SKELETON.md](docs/SKELETON.md).

- План: [PLAN.md](PLAN.md)
- Метод работы агентов: [CLAUDE.md](CLAUDE.md)
- Срез и хвосты: [docs/handoff/CURRENT.md](docs/handoff/CURRENT.md)
- Открытые вопросы: [docs/OPEN_QUESTIONS.md](docs/OPEN_QUESTIONS.md)
- Решения: [docs/adr/README.md](docs/adr/README.md)
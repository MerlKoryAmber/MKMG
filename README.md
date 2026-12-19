# MK MG — почтовый шлюз

Пограничный почтовый шлюз на месте первого шлюза: приём SMTP, проверка получателя в AD, SpamAssassin/ClamAV/DNSBL/SPF/DKIM/DMARC, правила с явной областью применения, три карантина, исходящие, веб-консоль (английский по умолчанию, русский переключением).

Статус: **этап 0** (стенд и факты). Кода ещё нет.

- План: [PLAN.md](PLAN.md)
- Метод работы агентов: [CLAUDE.md](CLAUDE.md)
- Срез и хвосты: [docs/handoff/CURRENT.md](docs/handoff/CURRENT.md)
- Открытые вопросы: [docs/OPEN_QUESTIONS.md](docs/OPEN_QUESTIONS.md)
- Решения: [docs/adr/README.md](docs/adr/README.md)
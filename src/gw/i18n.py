"""Interface strings: English is the msgid and the default language, Russian is a translation.

Stage 1a keeps the catalog in code so the CLI and tests can use it; the console (stage 5) moves it
to gettext/Babel catalogs with the same msgids (PLAN.md §4.1, ADR-0008).
"""

from __future__ import annotations

LANGUAGES = ("en", "ru")

RU: dict[str, str] = {
    # settings: labels
    "Check timeout": "Таймаут проверки",
    "Quarantine retention": "Срок хранения в карантине",
    "Spam score: low": "Спам-счёт: низкий",
    "Spam score: medium": "Спам-счёт: средний",
    "Spam score: high": "Спам-счёт: высокий",
    "Default interface language": "Язык интерфейса по умолчанию",
    # settings: hints
    "Maximum time for one check (spam, antivirus, DNS). A check that does not finish in time "
    "defers the message; it is never lost.":
        "Предел времени одной проверки (спам, антивирус, DNS). Не успела — письмо откладывается, "
        "но не теряется.",
    "How long a message in the spam or attachment quarantine is kept before it is deleted.":
        "Сколько хранится письмо в карантине до удаления.",
    "Messages with a SpamAssassin score at or above this: inbound go to the spam quarantine, outbound are blocked (starter rules).":
        "Письма со счётом SpamAssassin не ниже этого: входящие — в карантин спама, исходящие блокируются (стартовые правила).",
    "Inbound messages with a score at or above this go to the spam quarantine (starter rules).":
        "Входящие письма со счётом не ниже этого попадают в карантин спама (стартовые правила).",
    "Inbound messages with a score at or above this are blocked (starter rules).":
        "Входящие письма со счётом не ниже этого блокируются (стартовые правила).",
    "Language of the console for users who have not chosen one.":
        "Язык консоли для пользователей, которые его не выбрали.",
    # CLI (stage 1a operator interface). Error messages stay English (operational logs).
    "changed from default": "изменено относительно значения по умолчанию",
    "web not reachable at": "веб-служба недоступна по адресу",
    "stored value is invalid, the default is used":
        "сохранённое значение недопустимо, действует значение по умолчанию",
    # mail path (stage 1b)
    "Gateway host name": "Имя хоста шлюза",
    "Fully qualified name the gateway uses in the SMTP greeting. Empty: the system host name, if it is fully qualified.":
        "Полное имя, которым шлюз представляется в SMTP. Пусто — системное имя хоста, если оно полное.",
    "Accepted domains": "Принимаемые домены",
    "Domains the gateway accepts inbound mail for on port 25, separated by spaces or commas. Mail for any other domain is refused.":
        "Домены, для которых шлюз принимает входящую почту на порту 25, через пробел или запятую. "
        "Почта для других доменов отклоняется.",
    "Internal mail servers": "Внутренние почтовые серверы",
    "Networks allowed to send outbound mail through port 26, separated by spaces or commas.":
        "Сети, которым разрешено отправлять исходящую почту через порт 26, через пробел или запятую.",
    "Inbound next hop": "Следующий узел для входящих",
    "Where checked inbound mail goes, as [host] or [host]:port. Empty: mail waits in the queue.":
        "Куда уходит проверенная входящая почта: [хост] или [хост]:порт. Пусто — почта ждёт в очереди.",
    "Outbound next hop": "Следующий узел для исходящих",
    "Where checked outbound mail goes, as [host] or [host]:port. Empty: mail waits in the queue (the gateway does not deliver to the internet by itself).":
        "Куда уходит проверенная исходящая почта: [хост] или [хост]:порт. Пусто — почта ждёт в очереди "
        "(сам в интернет шлюз не доставляет).",
    "Maximum message size": "Максимальный размер письма",
    "Larger messages are refused during the SMTP session.": "Письма больше отклоняются ещё в SMTP-сессии.",
    "Simultaneous connections per IP": "Одновременных подключений с одного IP",
    "How many connections one client IP may keep open at once. 0 turns the limit off.":
        "Сколько подключений один IP может держать одновременно. 0 — без ограничения.",
    "Connections per minute per IP": "Подключений в минуту с одного IP",
    "How many new connections one client IP may open per minute. 0 turns the limit off.":
        "Сколько новых подключений один IP может открыть за минуту. 0 — без ограничения.",
    "Messages per minute per IP": "Писем в минуту с одного IP",
    "How many messages one client IP may send per minute. 0 turns the limit off.":
        "Сколько писем один IP может отправить за минуту. 0 — без ограничения.",
    "DNS blocklists": "Чёрные списки DNS (DNSBL)",
    "Blocklist zones checked when a client connects, separated by spaces or commas; zone*2 gives a list double weight. Empty: no blocklist check.":
        "Зоны чёрных списков, проверяемые при подключении, через пробел или запятую; zone*2 — двойной вес. "
        "Пусто — проверки нет.",
    "Blocklist score to refuse": "Порог отказа по чёрным спискам",
    "A client whose combined blocklist score reaches this value is refused.":
        "Клиенту, чей суммарный вес по спискам достиг этого значения, — отказ.",
    "Check recipients in Active Directory": "Проверять получателей в Active Directory",
    "Domain controllers": "Контроллеры домена",
    "Host names of domain controllers, optionally with :port, separated by spaces or commas. They are tried in order.":
        "Имена контроллеров домена, можно с :порт, через пробел или запятую. Опрашиваются по порядку.",
    "Connection security": "Защита подключения",
    "How the connection to AD is protected. Without encryption the service account password crosses the network in clear text: use it only in a lab.":
        "Как защищено подключение к AD. Без шифрования пароль служебной учётки идёт по сети открытым текстом — "
        "только для лаборатории.",
    "Search base": "База поиска",
    "Where in the directory recipients are searched, e.g. DC=example,DC=local.":
        "Где в каталоге искать получателей, например DC=example,DC=local.",
    "Service account": "Служебная учётная запись",
    "Read-only account used to search the directory, e.g. svc-mail@example.local. Its password is kept in a file on the server, not in the database.":
        "Учётка только на чтение для поиска в каталоге, например svc-mail@example.local. "
        "Пароль хранится в файле на сервере, не в базе.",
    "AD request timeout": "Тайм-аут запроса к AD",
    "A domain controller that does not answer in time counts as unavailable; the download is retried at the next interval and the previous list is kept.":
        "Контроллер, не ответивший вовремя, считается недоступным; выкачка повторяется в следующий раз, прежний список остаётся.",
    "MB": "МБ",
    "per minute": "в минуту",
    "Inbound mail for an address that is not in the mailbox list downloaded from AD is deferred (450) until the next download; if that download still lacks the address, it is refused (550).":
        "Почта на адрес, которого нет в списке ящиков из AD, откладывается (450) до следующей выкачки; "
        "если и она адреса не дала — отказ (550).",
    # Mail CLI diagnostics (trace, ad sync) stay English, like CLI errors since 1a: operational output.
    "Mailbox search filter": "Фильтр поиска ящиков",
    "LDAP filter for the objects whose addresses are downloaded (mail, proxyAddresses, userPrincipalName). Only addresses in the accepted domains are kept.":
        "LDAP-фильтр объектов, чьи адреса выкачиваются (mail, proxyAddresses, userPrincipalName). "
        "Сохраняются только адреса принимаемых доменов.",
    "Mailbox list download interval": "Интервал выкачки списка ящиков",
    "How often the list of mailboxes is downloaded from AD. A new mailbox starts receiving mail after the next download; until then senders are asked to retry (450).":
        "Как часто список ящиков выкачивается из AD. Новый ящик начинает получать почту после следующей "
        "выкачки; до тех пор отправителям отвечают «повторите позже» (450).",
    "Maximum age of the mailbox list": "Максимальный возраст списка ящиков",
    "When the last successful download is older than this, mail for addresses that are not in the list is deferred (450) instead of refused (550).":
        "Если последняя удачная выкачка старше этого срока, почта на адреса не из списка откладывается (450), "
        "а не отклоняется (550).",
    "Largest allowed drop in the list": "Допустимое уменьшение списка",
    "A download with this many percent fewer addresses than the previous list is refused and the previous list is kept (protects against a wrong filter or a partial answer).":
        "Выкачка, где адресов на столько процентов меньше прежнего, отвергается, прежний список остаётся "
        "(защита от неверного фильтра или неполного ответа).",
    "minutes": "минуты",
    "hours": "часы",
    "%": "%",
    # other gateway Mail Proxy options (stage 1b)
    "SMTP greeting text": "Текст приветствия SMTP",
    "Text after the host name in the SMTP greeting.": "Текст после имени хоста в приветствии SMTP.",
    "HELO checks": "Проверки HELO",
    "Require HELO and turn away clients whose HELO name is not a valid, fully qualified host name.":
        "Требовать HELO и не принимать клиентов, чьё имя в HELO не является правильным полным именем хоста.",
    "Check reverse DNS of clients": "Проверять обратную запись DNS клиента",
    "Turn away clients whose IP address has no matching host name in DNS; they are told to retry later (450). Many legitimate small servers fail this check.":
        "Не принимать клиентов, у IP которых нет соответствующего имени в DNS; им отвечают «повторите позже» (450). Многие честные небольшие серверы эту проверку не проходят.",
    "Check sender domain in DNS": "Проверять домен отправителя в DNS",
    "Turn away mail whose sender domain has no DNS record; usually answered with 450, retry later.":
        "Не принимать письма, у домена отправителя которых нет записи в DNS; обычно ответ 450 «повторите позже».",
    "International addresses (SMTPUTF8)": "Международные адреса (SMTPUTF8)",
    "Accept mail with non-ASCII addresses.": "Принимать почту с адресами не в ASCII.",
    "Inbound SMTP processes": "Процессов SMTP для входящих",
    "Most simultaneous inbound SMTP sessions on port 25.":
        "Наибольшее число одновременных входящих SMTP-сессий на порту 25.",
    "Outbound SMTP processes": "Процессов SMTP для исходящих",
    "Most simultaneous outbound SMTP sessions on port 26.":
        "Наибольшее число одновременных SMTP-сессий на порту 26.",
    "TLS details in Received header": "Сведения TLS в заголовке Received",
    "Record the TLS protocol and cipher of the incoming connection in the Received header.":
        "Записывать протокол и шифр TLS входящего подключения в заголовок Received.",
    "Log TLS sessions": "Журнал сессий TLS",
    "Write a summary of each TLS handshake to the mail log.":
        "Писать в почтовый журнал сводку каждого TLS-рукопожатия.",
    "Delay warning": "Предупреждение о задержке",
    "Tell the sender when a message could not be delivered for this long. 0: no warning.":
        "Сообщать отправителю, если письмо не удаётся доставить столько времени. 0 — не сообщать.",
    "Queue lifetime": "Срок жизни в очереди",
    "How long an undeliverable message is retried before it is returned to the sender.":
        "Сколько повторять доставку письма, прежде чем вернуть его отправителю.",
    "Networks without blocklist check": "Сети без проверки по чёрным спискам",
    "Client networks that are never checked against the blocklists, separated by spaces or commas.":
        "Сети клиентов, которые никогда не проверяются по чёрным спискам, через пробел или запятую.",    # checks (stage 2)
    "Antivirus check": "Антивирусная проверка",
    "Scan every message with ClamAV. What happens to a message with a virus is decided by the rules (starter set: virus quarantine). Content above the scanner's size limits is marked partial, not clean.":
        "Проверять каждое письмо ClamAV. Что делать с письмом с вирусом, решают правила (стартовый набор — "
        "карантин вирусов). Содержимое сверх лимитов размера сканера помечается partial, а не «чисто».",
    "Spam check": "Проверка на спам",
    "Score every message (inbound and outbound) with SpamAssassin; the score is recorded and added as a header.":
        "Оценивать каждое письмо (входящее и исходящее) SpamAssassin; счёт записывается и добавляется заголовком.",
    "Largest message for the spam check": "Наибольшее письмо для проверки на спам",
    "Larger messages are not scored (spam is rarely large); the verdict says so.":
        "Письма больше не оцениваются (спам редко бывает большим); это видно в вердикте.",
    "SPF check": "Проверка SPF",
    "Check the sender's SPF record during the SMTP session. Clients in the internal networks and in the networks without blocklist check are not checked.":
        "Проверять SPF отправителя во время SMTP-сессии. Клиенты из внутренних сетей и сетей без проверки "
        "по чёрным спискам не проверяются.",
    "On SPF fail": "При провале SPF",
    "What to do when the sender's domain says the client may not send for it (SPF fail): refuse the message, or accept it and only record the result.":
        "Что делать, если домен отправителя запрещает этому клиенту слать от его имени (SPF fail): отказать или "
        "принять и только записать результат.",
    "Virus signature source": "Источник сигнатур вирусов",
    "Address the signature updater downloads from (https://host/path). The default is Microsoft's public ClamAV mirror; the official database.clamav.net refuses some countries. Empty: no updates.":
        "Адрес, откуда обновляются сигнатуры (https://хост/путь). По умолчанию — публичное зеркало ClamAV от Microsoft; "
        "официальный database.clamav.net из некоторых стран не отдаёт. Пусто — без обновлений.",
    "KB": "КБ",
    "Resolver for checks": "Резолвер для проверок",
    "How the gateway's own resolver (used by blocklists, SPF and the spam check) finds answers: recursive asks the internet directly (recommended, many blocklists refuse public resolvers); forward sends queries to the host's resolvers, for networks that intercept DNS.":
        "Как собственный резолвер шлюза (чёрные списки, SPF, проверка на спам) получает ответы: recursive — сам "
        "спрашивает интернет (рекомендуется, многие чёрные списки не отвечают публичным резолверам); "
        "forward — пересылает на резолверы хоста, для сетей, где DNS перехватывают.",    # rules and quarantine (stages 3–4)
    "Notify sender on block": "Сообщать отправителю о блокировке",
    "When a rule blocks a message, send the sender a non-delivery report. Off by default: spam senders are usually forged, and reports to them land on innocent people.":
        "Если правило блокирует письмо, отправлять отправителю отчёт о недоставке. По умолчанию выключено, как в "
        "прежний шлюз: адрес отправителя спама обычно подделан, и отчёты получают непричастные люди.",
    "Dangerous file extensions": "Опасные расширения файлов",
    "Attachments with these extensions match the \"dangerous attachment\" condition of rules (comma-separated, without the dot).":
        "Вложения с такими расширениями подходят под условие правил «опасное вложение» (через запятую, без точки).",
    "Time zone for rules": "Часовой пояс правил",
    "Time zone in which the \"when\" conditions of rules (days, hours) are evaluated.":
        "Часовой пояс, в котором считаются условия «когда» в правилах (дни, часы).",
    "Virus quarantine retention": "Срок хранения карантина вирусов",
    "How long a message in the virus quarantine is kept before it is deleted.":
        "Сколько хранится письмо в карантине вирусов, прежде чем будет удалено.",
    "Daily quarantine report": "Ежедневная сводка карантина",
    "Once a day, send each recipient with new messages in the spam quarantine a list of them.":
        "Раз в сутки отправлять каждому получателю, у которого есть новые письма в карантине спама, их список.",
    "Quarantine link address": "Адрес ссылок карантина",
    "Address users open from the daily report (https://host). Empty: the report lists messages without release links.":
        "Адрес, который пользователи открывают из ежедневной сводки (https://хост). Пусто — в сводке список писем "
        "без ссылок на выпуск.",
    "Report sender": "Отправитель сводки",
    "Address the daily report and notices come from. Empty: postmaster at the gateway's host name.":
        "Адрес, от которого приходят сводка и уведомления. Пусто — postmaster на имени хоста шлюза.",
    "Language of messages to users": "Язык писем пользователям",
    "Language of the daily report, removed-attachment notices and non-delivery reports.":
        "Язык ежедневной сводки, уведомлений о снятых вложениях и отчётов о недоставке.",
    # units
    "seconds": "секунды",
    "days": "дни",
    "points": "баллы",
}

CATALOGS: dict[str, dict[str, str]] = {"en": {}, "ru": RU}

# msgids used in code outside the settings registry (the catalog test checks these too).
CODE_MSGIDS = ("changed from default", "stored value is invalid, the default is used", "web not reachable at")


def tr(msgid: str, lang: str = "en") -> str:
    """Translate; English (and any missing translation) returns the msgid itself."""
    return CATALOGS.get(lang, {}).get(msgid, msgid)

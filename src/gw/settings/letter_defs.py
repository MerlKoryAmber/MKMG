"""Letters to mailbox owners as settings (ADR-0035): subject and HTML text, for each language."""
# ruff: noqa: E501 - the text of the letters

from __future__ import annotations

from gw.settings.registry import SettingDef

REPORT_EN = '''\
<div style="font-family: Arial, sans-serif; font-size: 14px; color: #222222; max-width: 760px">
<h2 style="font-size: 18px">Messages in the quarantine: {{ count }}</h2>
<p>These messages addressed to {{ address }} are held as spam or because of an attachment. They are deleted automatically after {{ days }} days.</p>
{% if portal_url %}
<p><a href="{{ portal_url }}" style="font-weight: bold">Open my quarantine</a></p>
{% endif %}
{% for m in messages %}
<div style="border-top: 1px solid #cccccc; padding: 8px 0">
<div><b>{{ m.subject }}</b></div>
<div style="color: #666666">{{ m.received }} | {{ m.sender }} | {% if m.attachment %}held because of its attachment{% else %}score {{ m.score }}{% endif %}</div>
{% if m.release_url %}
<div>
<a href="{{ m.release_url }}">Deliver</a> &middot;
<a href="{{ m.delete_url }}">Delete</a>
{% if m.welcome_url %}
&middot; <a href="{{ m.welcome_url }}">Always accept this sender</a>
&middot; <a href="{{ m.block_url }}">Block this sender</a>
{% endif %}
</div>
{% endif %}
</div>
{% endfor %}
{% if not_shown %}
<p>And {{ not_shown }} more{% if portal_url %}: open the quarantine to see them{% endif %}.</p>
{% endif %}
{% if not portal_url %}
<p>Ask your administrator to release a message you need.</p>
{% endif %}
<p style="color: #666666; font-size: 12px">Time zone: {{ time_zone }}.{% if portal_url %} Do not forward this letter: its links open your quarantine.{% endif %}</p>
</div>'''
REPORT_RU = '''\
<div style="font-family: Arial, sans-serif; font-size: 14px; color: #222222; max-width: 760px">
<h2 style="font-size: 18px">Писем в карантине: {{ count }}</h2>
<p>Эти письма на адрес {{ address }} задержаны как спам или из-за вложения. Через {{ days }} дн. они удаляются автоматически.</p>
{% if portal_url %}
<p><a href="{{ portal_url }}" style="font-weight: bold">Открыть мой карантин</a></p>
{% endif %}
{% for m in messages %}
<div style="border-top: 1px solid #cccccc; padding: 8px 0">
<div><b>{{ m.subject }}</b></div>
<div style="color: #666666">{{ m.received }} | {{ m.sender }} | {% if m.attachment %}задержано из-за вложения{% else %}счёт {{ m.score }}{% endif %}</div>
{% if m.release_url %}
<div>
<a href="{{ m.release_url }}">Доставить</a> &middot;
<a href="{{ m.delete_url }}">Удалить</a>
{% if m.welcome_url %}
&middot; <a href="{{ m.welcome_url }}">Всегда принимать этого отправителя</a>
&middot; <a href="{{ m.block_url }}">Блокировать этого отправителя</a>
{% endif %}
</div>
{% endif %}
</div>
{% endfor %}
{% if not_shown %}
<p>И ещё {{ not_shown }}{% if portal_url %}: откройте карантин, чтобы увидеть их{% endif %}.</p>
{% endif %}
{% if not portal_url %}
<p>Чтобы получить нужное письмо, обратитесь к администратору.</p>
{% endif %}
<p style="color: #666666; font-size: 12px">Часовой пояс: {{ time_zone }}.{% if portal_url %} Не пересылайте это письмо: ссылки в нём открывают ваш карантин.{% endif %}</p>
</div>'''
LINK_EN = '''\
<div style="font-family: Arial, sans-serif; font-size: 14px; color: #222222; max-width: 760px">
<p>Somebody asked for a link to the quarantine of {{ address }}.</p>
<p><a href="{{ portal_url }}" style="font-weight: bold">Open my quarantine</a></p>
<p style="color: #666666; font-size: 12px">The link works for {{ days }} days. Do not forward this letter: the link opens your quarantine. If it was not you, delete this letter.</p>
</div>'''
LINK_RU = '''\
<div style="font-family: Arial, sans-serif; font-size: 14px; color: #222222; max-width: 760px">
<p>Для адреса {{ address }} запросили ссылку на карантин.</p>
<p><a href="{{ portal_url }}" style="font-weight: bold">Открыть мой карантин</a></p>
<p style="color: #666666; font-size: 12px">Ссылка действует {{ days }} дн. Не пересылайте это письмо: ссылка открывает ваш карантин. Если это были не вы, удалите письмо.</p>
</div>'''


def _check(letter: str, part: str):
    def validate(value: str) -> str | None:
        from gw.quarantine import letters  # it reads settings itself

        try:
            letters.check(letter, part, value)
        except letters.LetterError as exc:
            return str(exc)
        return None
    return validate


_HINT = "Variables in double braces are replaced when the letter is sent."
LETTER_DEFS = [
    SettingDef(key="letters.report_subject_en", label="Quarantine report, English: subject", hint=_HINT, type=str,
               default="Quarantine report: {{ count }} message(s)", validate=_check("report", "subject")),
    SettingDef(key="letters.report_html_en", label="Quarantine report, English: text", hint=_HINT, type=str,
               default=REPORT_EN, multiline=True, validate=_check("report", "html")),
    SettingDef(key="letters.report_subject_ru", label="Quarantine report, Russian: subject", hint=_HINT, type=str,
               default="Сводка карантина: писем — {{ count }}", validate=_check("report", "subject")),
    SettingDef(key="letters.report_html_ru", label="Quarantine report, Russian: text", hint=_HINT, type=str,
               default=REPORT_RU, multiline=True, validate=_check("report", "html")),
    SettingDef(key="letters.link_subject_en", label="Letter with a link, English: subject", hint=_HINT, type=str,
               default="Link to your quarantine", validate=_check("link", "subject")),
    SettingDef(key="letters.link_html_en", label="Letter with a link, English: text", hint=_HINT, type=str,
               default=LINK_EN, multiline=True, validate=_check("link", "html")),
    SettingDef(key="letters.link_subject_ru", label="Letter with a link, Russian: subject", hint=_HINT, type=str,
               default="Ссылка на ваш карантин", validate=_check("link", "subject")),
    SettingDef(key="letters.link_html_ru", label="Letter with a link, Russian: text", hint=_HINT, type=str,
               default=LINK_RU, multiline=True, validate=_check("link", "html")),
]

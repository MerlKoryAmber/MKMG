"""Descriptions of the starter set (rules/starter.yaml): stored in English, shown translated."""

from gw.i18n import N_

DESCRIPTIONS = frozenset((
    N_("Senders whose mail is always blocked (addresses, domains). Empty after install."),
    N_("Senders whose mail is never treated as spam (addresses, domains). Empty after install."),
    N_("Addresses of our domains that are not in Active Directory (User Management - LDAP / Active "
       "Directory)."),
    N_("ClamAV found a virus."),
    N_("The MIME structure cannot be trusted (parts may differ from what a mail client shows)."),
    N_("Attachments with an extension from the list of dangerous extensions (Virus Detector settings)."),
    N_("An archive with a file from the list of dangerous extensions inside (Virus Detector settings)."),
    N_("An archive with a password - the antivirus cannot look inside."),
    N_("An Office document with macros, attached or in an archive."),
    N_("Spam score at or above the high spam threshold (Spam Detector settings)."),
    N_("Spam score at or above the medium spam threshold (Spam Detector settings)."),
    N_("Spam score at or above the low spam threshold (Spam Detector settings)."),
    N_("Blocklist score at or above the score for the rules (Mail Proxy - DNSBL). Never matches while "
       "that score is 0."),
    N_("DMARC did not confirm the domain in From, and its owner asks to quarantine or reject such mail;"
       " or From names no single domain."),
    N_('SPF fail. Such mail gets this far only when "On SPF fail" (Mail Proxy - Options) is "Only mark '
       '(header)".'),
    N_("Recipients outside our domains (accepted domains in Mail Proxy settings)."),
    N_("Our senders whose outgoing mail gets the disclaimer (addresses, domains). Empty after install."),
    N_("What must not leave unchecked. After install - messages above 25 MB; add file types and "
       "patterns."),
))

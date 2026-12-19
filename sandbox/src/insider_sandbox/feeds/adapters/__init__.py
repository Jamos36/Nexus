"""Every adapter, by feed name."""
from __future__ import annotations

from .cert import CertFeed
from .mail import MailAuditFeed, MailTraceFeed
from .network import DlpFeed, PacsFeed, ProxyFeed
from .uam import UamCefFeed, UamJsonFeed
from .windows import PowerShellFeed, PrintServiceFeed, SecurityFeed, SysmonFeed

ADAPTERS = {c.name: c for c in (UamCefFeed, UamJsonFeed, SysmonFeed, PowerShellFeed, SecurityFeed, PrintServiceFeed, MailTraceFeed, MailAuditFeed,
                                ProxyFeed, DlpFeed, PacsFeed, CertFeed)}


def all_feeds() -> dict:
    return {name: cls() for name, cls in ADAPTERS.items()}

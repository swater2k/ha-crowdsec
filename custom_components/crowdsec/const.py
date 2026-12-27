from __future__ import annotations

from typing import Final

DOMAIN: Final = "crowdsec"

# Die LAPI akzeptiert nur einen User-Agent der Form ``name/version``. Bei anderen Werten antwortet
# sie mit 401, auch wenn das Passwort richtig ist. Die Version muss gleich wie in manifest.json
# sein. Ein Test prüft das.
USER_AGENT: Final = "ha-crowdsec/0.2.4"

CONF_MACHINE_ID: Final = "machine_id"
CONF_SCAN_INTERVAL: Final = "scan_interval"

CONF_CONTROL_UNBAN: Final = "control_unban"
CONF_CONTROL_BAN: Final = "control_ban"

CONF_WEB_UI_URL: Final = "web_ui_url"

# Die Metriken der Agents sind optional. Format: „name = url“, eine Zeile für jeden Agent.
CONF_METRICS_URL: Final = "metrics_url"
CONF_AGENT_METRICS: Final = "agent_metrics"
CONF_AGENT_TIMEOUT: Final = "agent_timeout"
CONF_BOUNCER_TIMEOUT: Final = "bouncer_timeout"
CONF_LOG_TIMEOUT: Final = "log_timeout"
SECTION_METRICS: Final = "metrics"

# Minuten. Agents melden sich jede Minute. Bouncer fragen meist alle 10 bis 60 s an. Manche Logs
# haben lange keine neuen Zeilen.
DEFAULT_AGENT_TIMEOUT: Final = 5
DEFAULT_BOUNCER_TIMEOUT: Final = 10
DEFAULT_LOG_TIMEOUT: Final = 1440

DEFAULT_PORT: Final = 8080
DEFAULT_SCAN_INTERVAL: Final = 60
MIN_SCAN_INTERVAL: Final = 15
MAX_SCAN_INTERVAL: Final = 900
# Die Statistik lädt alle Alerts von 24 Stunden. Deshalb ist das Intervall länger.
STATS_INTERVAL: Final = 300

# Die Community-Blocklist (CAPI) enthält in einem Alert sehr viele Decisions. Der Filter auf dem
# Server hält die Antwort klein.
ORIGINS: Final = ("crowdsec", "cscli")

EVENT_BAN: Final = "ban"
MAX_EVENTS_PER_UPDATE: Final = 25
MAX_LISTED_BANS: Final = 10

from ..models import BrowserDevice
from ..schemas.browser_identity import BrowserDeviceView

# Specific products come before browsers and operating systems whose tokens they reuse.
_BROWSERS = (
    ("Edg/", "Edge"), ("EdgA/", "Edge"), ("EdgiOS/", "Edge"),
    ("OPR/", "Opera"), ("OPiOS/", "Opera"), ("SamsungBrowser/", "Samsung Internet"),
    ("Vivaldi/", "Vivaldi"), ("Firefox/", "Firefox"), ("FxiOS/", "Firefox"),
    ("Chromium/", "Chromium"), ("Chrome/", "Chrome"), ("CriOS/", "Chrome"),
    ("Version/", "Safari"),
)
_OPERATING_SYSTEMS = (
    ("iPhone", "iOS"), ("iPad", "iPadOS"), ("iPod", "iOS"),
    ("Android", "Android"), ("CrOS", "ChromeOS"), ("Windows", "Windows"),
    ("Macintosh", "macOS"), ("Linux", "Linux"),
)


def device_names(user_agent: str) -> tuple[str | None, str | None]:
    browser = next((name for token, name in _BROWSERS if token in user_agent), None)
    system = next((name for token, name in _OPERATING_SYSTEMS if token in user_agent), None)
    if browser == "Safari" and "Safari/" not in user_agent:
        browser = None
    return browser, system


def record_device_names(device: BrowserDevice, user_agent: str) -> None:
    browser, system = device_names(user_agent)
    if browser is not None:
        device.browser_name = browser
    if system is not None:
        device.os_name = system


def device_view(device: BrowserDevice) -> BrowserDeviceView:
    return BrowserDeviceView(
        device_id=device.device_id, revoked=device.revoked_at is not None,
        group_approved=device.group_approved and device.revoked_at is None,
        browser_name=device.browser_name, os_name=device.os_name, label=device.label, is_root=device.is_root,
    )

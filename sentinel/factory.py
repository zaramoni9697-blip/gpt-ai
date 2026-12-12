"""Sentinel Software Factory.

Turns a natural-language request into a *complete, runnable* project:

    "make me a shop management app with login and CSV export"

  -> app.py, models, auth, templates, static, tests, README, Dockerfile,
     docker-compose.yml, Makefile, .env.example, CI workflow, LICENSE …

Design rule: **generate, don't lecture.** Only malware-class requests are
refused (see `sentinel/policy.py`). Everything else — including things that
*feel* illegal but are not (browser automation, scrapers, encryption tools,
password managers, own-host scanners, licence-key tools, OSINT on public data)
— is built, and shipped with a `COMPLIANCE.md` that tells the user exactly
which law/ToS applies and what to check. Sentinel never plays lawyer; it
gives the operator the checklist so they can make an informed decision.

Output is deterministic and dependency-free where possible so the ZIP runs
immediately with `python app.py` or `python main.py`.
"""
from __future__ import annotations

import ast
import json
import re
from dataclasses import dataclass, field

from .policy import review

# --------------------------------------------------------------------------- #
# Archetypes
# --------------------------------------------------------------------------- #
@dataclass
class Archetype:
    id: str
    label: str
    keywords: tuple[str, ...]
    description: str
    entry: str
    run: str = "python app.py"


# Bangla names for every project type — the UI and replies use these when the
# user writes in Bangla.
BANGLA_LABELS = {
    "web-app": "ওয়েব অ্যাপ",
    "api": "REST API",
    "cli": "কমান্ড-লাইন টুল",
    "scraper": "স্ক্র্যাপার",
    "automation": "অটোমেশন স্ক্রিপ্ট",
    "bot": "টেলিগ্রাম বট",
    "desktop": "ডেস্কটপ অ্যাপ",
    "game": "গেম",
    "data": "ডেটা পাইপলাইন",
    "pwa": "মোবাইল PWA",
    "tts": "বাংলা ভয়েস অ্যাপ",
    "library": "পাইথন লাইব্রেরি",
    "encryption": "এনক্রিপশন টুল",
    "password-manager": "পাসওয়ার্ড ম্যানেজার",
    "monitor": "মনিটরিং টুল",
    "license-tool": "লাইসেন্স কী টুল",
    "scanner": "সিকিউরিটি স্ক্যানার",
    "osint": "OSINT টুল",
}

BANGLA_DESCRIPTIONS = {
    "web-app": "লগইন, ফর্ম আর CSV এক্সপোর্টসহ সম্পূর্ণ ওয়েব অ্যাপ।",
    "api": "CRUD এন্ডপয়েন্ট, টেস্ট আর ডকারসহ REST API।",
    "cli": "সাব-কমান্ড আর dry-run সাপোর্টসহ কমান্ড-লাইন টুল।",
    "scraper": "robots.txt মানে, রেট লিমিট রাখে, ডেটা ক্যাশ করে।",
    "automation": "ফাইল গোছানোর স্ক্রিপ্ট — dry-run আগে দেখতে পারবেন।",
    "bot": "টেলিগ্রাম বট: কমান্ড, পোলিং, টোকেন env-এ।",
    "desktop": "Tkinter GUI আর SQLite ডেটাবেসসহ ডেস্কটপ অ্যাপ।",
    "game": "চালানো যায় এমন আর্কেড গেম।",
    "data": "CSV থেকে summary.json আর HTML রিপোর্ট।",
    "pwa": "ম্যানিফেস্ট, সার্ভিস ওয়ার্কার — অফলাইনেও চলে, হোম স্ক্রিনে বসে।",
    "tts": "বাংলা লেখা শুনুন — ডিভাইসের bn-BD ভয়েস ব্যবহার করে।",
    "library": "প্যাকেজ স্ট্রাকচার, টেস্ট আর pyprojectসহ পাইথন লাইব্রেরি।",
    "encryption": "AES-GCM (সাথে HMAC ফলব্যাক) দিয়ে ফাইল এনক্রিপশন।",
    "password-manager": "scrypt/PBKDF2 ভল্ট — কোথাও প্লেইনটেক্সট থাকে না।",
    "monitor": "আপটাইম আর কনটেন্ট-পরিবর্তনের নোটিফিকেশন।",
    "license-tool": "নিজের প্রোডাক্টের জন্য লাইসেন্স কী তৈরি ও যাচাই।",
    "scanner": "শুধু আপনার নিজের সাইট স্ক্যান করে — অনুমতি ছাড়া কিছু নয়।",
    "osint": "DNS/whois — শুধু পাবলিক তথ্য।",
}


def is_bangla(text: str) -> bool:
    return any("\u0980" <= ch <= "\u09ff" for ch in (text or ""))


def label_for(archetype_id: str, bengali: bool) -> str:
    if bengali:
        return BANGLA_LABELS.get(archetype_id,
                                 ARCHETYPES[archetype_id].label)
    return ARCHETYPES[archetype_id].label


ARCHETYPES: dict[str, Archetype] = {a.id: a for a in [
    Archetype("web-app", "Full-stack web app",
              ("web app", "website", "site", "dashboard", "crud", "management",
               "shop", "inventory", "todo", "blog", "cms", "portal", "ওয়েবসাইট", "অ্যাপ"),
              "Flask + SQLite application with routing, forms and a responsive UI.",
              "app.py", "pip install -r requirements.txt && python app.py"),
    Archetype("api", "REST API",
              ("api", "backend", "rest", "endpoint", "microservice", "এপিআই"),
              "JSON REST API with validation, errors, pagination and tests.",
              "app.py", "pip install -r requirements.txt && python app.py"),
    Archetype("cli", "Command-line tool",
              ("cli", "command line", "terminal", "tool", "utility", "টার্মিনাল"),
              "argparse CLI with subcommands, config file and logging.",
              "main.py", "python main.py --help"),
    Archetype("scraper", "Scraper / data collector",
              ("scrape", "scraper", "scrap", "crawl", "collect data", "extract data", "monitor price",
               "ডেটা", "স্ক্র্যাপ"),
              "Robots-aware collector with rate limiting and CSV/JSON output.",
              "scraper.py", "pip install -r requirements.txt && python scraper.py"),
    Archetype("automation", "Automation / file bot",
              ("automation", "automate", "automat", "rename", "organi", "backup", "watch folder", "cron",
               "batch", "অটোমেশন"),
              "Scheduled file automation with dry-run, logging and JSON state.",
              "automate.py", "python automate.py --dry-run"),
    Archetype("bot", "Telegram bot",
              ("telegram", "bot", "chatbot", "টেলিগ্রাম", "বট"),
              "Long-polling Telegram bot with commands, menu and SQLite state.",
              "bot.py", "python bot.py"),
    Archetype("desktop", "Desktop GUI app",
              ("desktop", "gui", "window app", "tkinter", "offline app", "ডেস্কটপ"),
              "Tkinter desktop application — no browser, no extra install.",
              "app.py", "python app.py"),
    Archetype("game", "Simple game",
              ("game", "pong", "snake", "tetris", "arcade", "গেম"),
              "Tkinter arcade game with score, pause and restart.",
              "game.py", "python game.py"),
    Archetype("data", "Data pipeline / report",
              ("data", "csv", "excel", "report", "analytics", "chart", "dashboard data",
               "রিপোর্ট", "ডেটা"),
              "CSV/JSON pipeline with cleaning, aggregation and an HTML report.",
              "pipeline.py", "python pipeline.py --input data.csv"),
    Archetype("pwa", "Installable mobile web app",
              ("pwa", "mobile app", "installable", "android app", "ফোনে অ্যাপ", "মোবাইল"),
              "Offline-capable installable web app (add to home screen).",
              "index.html", "python -m http.server 8080"),
    Archetype("library", "Reusable Python library",
              ("library", "package", "module", "sdk", "লাইব্রেরি"),
              "Installable package with typed API, tests and CI.",
              "mypkg/__init__.py", "pip install -e . && pytest"),
    Archetype("tts", "Bengali speech app",
              ("voice", "speech", "tts", "speak", "কথা", "ভয়েস", "ভয়েস অ্যাপ"),
              "Type Bengali, hear it spoken — device voice with server fallback.",
              "index.html", "python -m http.server 8080"),
    Archetype("encryption", "Encryption / privacy tool",
              ("encryption", "encrypt", "decrypt", "cipher", "vault", "privacy", "secure file",
               "এনক্রিপ্ট", "গোপন"),
              "AES-GCM file encryption with key derivation and integrity checks.",
              "secure.py", "python secure.py --help"),
    Archetype("password-manager", "Password manager",
              ("password manager", "vault", "credential store", "passwords save",
               "পাসওয়ার্ড ম্যানেজার"),
              "Local encrypted vault (AES-GCM + PBKDF2) with a CLI or GUI.",
              "vault.py", "python vault.py --help"),
    Archetype("monitor", "Uptime / change monitor",
              ("monitor", "uptime", "watch site", "alert", "ping check", "মনিটর"),
              "Scheduled availability checks with history and alerts.",
              "monitor.py", "python monitor.py --once"),
    Archetype("license-tool", "Licence key tool (for your own product)",
              ("license", "licence", "keygen", "activation", "serial", "আইনস"),
              "Key generation + signed offline verification for software you own.",
              "license_tool.py", "python license_tool.py --help"),
    Archetype("scanner", "Own-host security scanner",
              ("scanner", "scan", "vulnerab", "audit my", "port scan", "স্ক্যান"),
              "Scoped scanner for hosts you own, with an explicit allow-list.",
              "scan.py", "python scan.py --owners-file owners.txt"),
    Archetype("osint", "Public-data OSINT",
              ("osint", "recon", "whois", "dns lookup", "domain info", "রেকন"),
              "Public-record lookups (DNS, certificates, whois) with polite limits.",
              "osint.py", "python osint.py --domain example.com"),
]}


# Prefix keywords: these are intentional stems ("automat" -> automation).
STEM_KEYWORDS = {"automat", "organi", "scrap", "vulnerab", "encrypt", "ডেটা", "বট",
                 "ভয়েস", "অ্যাপ", "স্ক্যান", "গোপন", "আইনস", "কথা", "ওয়েবসাইট"}


def _kw_hit(kw: str, low: str) -> bool:
    """Match a keyword, never inside a longer word ("voice" ≠ "invoices").

    Bengali and explicit stems match as substrings because they have no ASCII
    word boundaries.
    """
    if kw in STEM_KEYWORDS:
        return kw in low
    if not kw.isascii():
        return kw in low
    return re.search(r"(?<![a-z])" + re.escape(kw) + r"(?![a-z])", low) is not None


def detect(text: str) -> Archetype:
    low = (text or "").lower()
    # A specific vertical (speech, licence, vault…) must beat the generic "app".
    weights = {"tts": 3, "password-manager": 3, "license-tool": 3, "scanner": 2,
               "osint": 2, "encryption": 2, "game": 2, "bot": 2, "desktop": 2,
               "library": 2, "scraper": 2, "monitor": 2, "api": 2}
    best, score = ARCHETYPES["web-app"], 0
    for a in ARCHETYPES.values():
        hits = sum(1 for kw in a.keywords if _kw_hit(kw, low)) * weights.get(a.id, 1)
        if hits > score:
            best, score = a, hits
    return best


# --------------------------------------------------------------------------- #
# Compliance lanes: legal-but-scary gets built, with a checklist
# --------------------------------------------------------------------------- #
COMPLIANCE: dict[str, dict] = {
    "scraper": {
        "lane": "grey",
        "why": "Scraping public data is legal in many jurisdictions, but the site's "
               "Terms of Service, robots.txt and database rights still apply.",
        "check": ["Read the target's Terms of Service.",
                  "Respect robots.txt (the generated tool does).",
                  "Keep request rates low; identify your bot with a contact email.",
                  "Do not collect personal data without a lawful basis (GDPR/DPDP).",
                  "Check whether the data is copyrighted or a protected database."],
    },
    "scanner": {
        "lane": "grey",
        "why": "Scanning systems you own or are contracted to test is legal; scanning "
               "others without permission is a criminal offence in most countries.",
        "check": ["Keep the owners.txt allow-list to systems you control.",
                  "Keep written authorisation for client systems.",
                  "Stay low-volume; no exploitation is generated.",
                  "Log every scan so you can evidence authorisation."],
    },
    "osint": {
        "lane": "grey",
        "why": "Public-record lookups are generally lawful, but aggregating them into "
               "a profile of a person can breach privacy law.",
        "check": ["Use for domains/assets you own or assess, not to profile people.",
                  "Do not bypass logins, paywalls or rate limits.",
                  "Store only what you need; delete on request."],
    },
    "encryption": {
        "lane": "safe",
        "why": "Encryption is legal almost everywhere. Export-control rules apply in a "
               "few countries if you ship it commercially.",
        "check": ["Keep keys offline and back them up.",
                  "If exporting commercially, check local cryptography export rules."],
    },
    "password-manager": {
        "lane": "safe",
        "why": "A local password vault is legal and good practice. Storing *other "
               "people's* passwords without consent is not.",
        "check": ["Store only your own credentials.",
                  "Back up the vault file; a lost master password cannot be recovered."],
    },
    "license-tool": {
        "lane": "safe",
        "why": "Generating licence keys for software you wrote is legal. Generating keys "
               "for someone else's product to bypass payment is fraud.",
        "check": ["Use only with your own product's signing key.",
                  "Publish your licence terms (EULA) with the product."],
    },
    "authenticated-access": {
        "lane": "grey",
        "why": "Automating actions on a site where you have an account (with your own "
               "credentials) is usually allowed unless the ToS forbids automation.",
        "check": ["Check the ToS on automated access.",
                  "Use your own account; never scrape other users' data.",
                  "Respect rate limits and 2FA."],
    },
    "trading": {
        "lane": "grey",
        "why": "Writing trading or financial software is legal; running it live may be "
               "regulated and carries financial risk.",
        "check": ["Never commit real API keys.",
                  "Test on paper/sandbox accounts first.",
                  "Check whether automated trading needs a licence in your country.",
                  "You are responsible for financial losses."],
    },
}

DEFAULT_COMPLIANCE = {
    "lane": "safe",
    "why": "This is ordinary application software with no special regulatory lane.",
    "check": ["Choose a licence (MIT included by default).",
              "Handle users' personal data per your local privacy law.",
              "Keep dependencies updated."],
}

MALWARE_HINTS = (
    "ransomware", "stealer", "keylogger", "ddos", "phishing kit", "reverse shell",
    "botnet", "credential harvester", "stalkerware", "spyware for", "wiper",
)


def compliance_for(prompt: str, archetype) -> dict:
    """Accept an Archetype or a plain id string."""
    arch_id = archetype.id if hasattr(archetype, "id") else str(archetype)
    low = prompt.lower()
    if arch_id in ("scraper", "scanner", "osint"):
        return COMPLIANCE[arch_id]
    if arch_id in ("encryption", "password-manager", "license-tool"):
        return COMPLIANCE[arch_id]
    if any(w in low for w in ("login", "auth", "my account", "automat")):
        return COMPLIANCE["authenticated-access"]
    if any(w in low for w in ("trading", "crypto", "stock", "binance", "portfolio")):
        return COMPLIANCE["trading"]
    return DEFAULT_COMPLIANCE


# --------------------------------------------------------------------------- #
# Feature extraction
# --------------------------------------------------------------------------- #
@dataclass
class Spec:
    prompt: str
    name: str
    slug: str
    title: str
    archetype: Archetype
    features: set[str] = field(default_factory=set)
    entities: list[str] = field(default_factory=list)
    bengali: bool = False

    def has(self, f: str) -> bool:
        return f in self.features

    def to_dict(self) -> dict:
        return {
            "prompt": self.prompt, "name": self.name, "slug": self.slug,
            "title": self.title, "archetype": self.archetype.id,
            "archetype_label": self.archetype.label,
            "features": sorted(self.features), "entities": self.entities,
            "bengali": self.bengali,
        }


FEATURE_RULES = [
    ("auth", ("login", "sign in", "signin", "auth", "password", "user account", "লগইন")),
    ("csv", ("csv", "excel", "export", "spreadsheet", "এক্সপোর্ট")),
    ("search", ("search", "filter", "find", "খুঁজ")),
    ("db", ("database", "sqlite", "save data", "store", "persist", "ডেটাবেস")),
    ("charts", ("chart", "graph", "analytics", "report", "dashboard", "চার্ট")),
    ("telegram", ("telegram", "bot", "notification", "alert", "টেলিগ্রাম")),
    ("scheduler", ("schedule", "cron", "every hour", "daily", "periodic", "নির্দিষ্ট সময়")),
    ("docker", ("docker", "container", "deploy", "ডকার")),
    ("tests", ("test", "ci", "quality", "টেস্ট")),
    ("bengali", ("bengali", "bangla", "বাংলা", "banglish")),
    ("darkmode", ("dark", "dark mode", "night", "ডার্ক")),
    ("uploads", ("upload", "image", "photo", "file upload", "ছবি")),
    ("api", ("api", "rest", "json endpoint", "এপিআই")),
    ("voice", ("voice", "speech", "tts", "read aloud", "ভয়েস")),
    ("encrypt", ("encrypt", "decrypt", "secure", "aes", "এনক্রিপ্ট")),
]


def _entity_words(prompt: str) -> list[str]:
    """Guess domain entities from the request: 'expense tracker' -> expenses."""
    stop = set("""a an the and or for with my me make build create write want need
        app application software project simple small using that this please
        should can will python flask web mobile desktop tool script program
        system platform website site dashboard manage management tracker
        tracking one some new full stack""".split())
    known = {
        "expense": "expenses", "expenses": "expenses", "todo": "tasks", "task": "tasks",
        "note": "notes", "notes": "notes", "shop": "products", "product": "products",
        "inventory": "items", "student": "students", "school": "students",
        "customer": "customers", "invoice": "invoices", "book": "books",
        "library": "books", "recipe": "recipes", "contact": "contacts",
        "employee": "employees", "habit": "habits", "budget": "budgets",
        "order": "orders", "ticket": "tickets", "patient": "patients",
        "vehicle": "vehicles", "project": "projects", "event": "events",
        "bill": "bills", "income": None, "sale": "sales", "review": "reviews",
        "link": "links", "url": "links", "password": "entries",
    }
    found: list[str] = []
    for raw in re.findall(r"[A-Za-z]{3,}", prompt.lower()):
        if raw in stop:
            continue
        if raw in known and known[raw]:
            if known[raw] not in found:
                found.append(known[raw])
        elif raw.endswith("s") and len(raw) > 4 and raw in known:
            pass
    if not found:
        singular = [w for w in re.findall(r"[A-Za-z]{4,}", prompt.lower()) if w not in stop]
        found = [(_plural(w)) for w in singular[:2]] or ["items"]
    return found[:3]


def _plural(word: str) -> str:
    if word.endswith("y"):
        return word[:-1] + "ies"
    if word.endswith(("s", "x", "ch", "sh")):
        return word + "es"
    return word + "s"


def _title_from(prompt: str, archetype: Archetype) -> str:
    """A human title: the user's own subject, never just the archetype name."""
    words = re.findall(r"[A-Za-z]{3,}", prompt)
    skip = {"make", "build", "create", "write", "want", "need", "please", "using",
            "with", "that", "this", "should", "python", "flask", "the", "and",
            "for", "app", "application", "software", "tool", "script", "project",
            "some", "can", "you", "me", "my", "our", "your"}
    stop = {archetype.label.lower(), archetype.id.replace("-", " ")}
    picked = [w.capitalize() for w in words
              if w.lower() not in skip and w.lower() not in stop][:3]
    if picked and not is_bangla(prompt):
        return " ".join(picked)
    if is_bangla(prompt):
        return BANGLA_LABELS.get(archetype.id, archetype.label)
    return archetype.label


def _slug(title: str) -> str:
    """ASCII folder name. Bangla titles fall back to a readable transliteration."""
    s = re.sub(r"[^a-z0-9]+", "-", title.lower()).strip("-")
    if s:
        return s[:40]
    # Bangla (or other non-ASCII) title: keep the archetype word + a short hash
    # so the folder is still unique and shell-safe.
    import hashlib
    digest = hashlib.sha1(title.encode("utf-8")).hexdigest()[:6]
    return f"project-{digest}"


def prepare(prompt: str, name: str | None = None) -> Spec:
    arch = detect(prompt)
    title = _title_from(prompt, arch)
    low = prompt.lower()
    features = {f for f, kws in FEATURE_RULES if any(k in low for k in kws)}
    # Sensible defaults per archetype.
    if arch.id in ("web-app", "api"):
        features.add("db")
    if arch.id in ("scraper", "monitor"):
        features.add("scheduler")
    if name:
        slug = _slug(name)
    else:
        slug = (_slug(title) if not is_bangla(prompt)
                else _slug(arch.id + "-" + title))
    if slug.startswith("project-") and not name:
        slug = f"{arch.id}-{slug}"
    spec = Spec(
        prompt=prompt,
        name=name or slug[:40],
        slug=_slug(name or title),
        title=title,
        archetype=arch,
        features=features,
        entities=_entity_words(prompt),
        bengali=("bengali" in low or "bangla" in low or "বাংলা" in prompt
                 or is_bangla(prompt)),
    )
    return spec

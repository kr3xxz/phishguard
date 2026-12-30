"""Write the two targeted sets that v1.3 adds (run once, before any model change).

Both sets are invented. Every entry is written out below by hand; the script only spells the
addresses, checks them and writes the files. It never overwrites an existing file.

``tests/fixtures/tenant_names.csv``  phishing-style addresses of tenants on user-content platforms
    that the hosting list of v1.2 already knows, so that the set measures how a tenant's name is
    read and not whether the platform is listed. Three kinds per platform:
    ``bare_plain``     nothing after the host, an invented name without meaning (two per platform)
    ``bare_telltale``  nothing after the host, a name made of sign-in or account words
    ``with_page``      a page with a sign-in path

``tests/fixtures/lookalike_unlisted.csv``  look-alikes of well-known names that are NOT on the brand
    list (``config.BRANDS``), each bare and with a sign-in path:
    ``foreign_letter``  one letter replaced by its twin from the Cyrillic or Greek alphabet
    ``digit_swap``      a digit in place of a letter
    ``letter_pair``     ``rn`` for ``m`` or ``vv`` for ``w``
    ``typo``            one typing error (a letter doubled, dropped, replaced or two swapped)
    ``mixed_alphabet``  a made-up name that imitates nothing, with one foreign letter in it
    The names were chosen as "well known and not on the list" before the rule that should catch
    them was written; nothing about a popularity rank was looked up for them.

Checks: every URL is analysable; no entry of the look-alike set fires a brand feature of the v1.2
code (it would not be "on no brand list"); no plain tenant name holds a sign-in word or a brand.

Usage:  .venv\\Scripts\\python.exe -I scripts\\build_targeted_fixtures_v13.py
"""

from __future__ import annotations

import csv
import sys

from phishguard import config, features, hosting, idn
from phishguard.integrity import sha256_file

# --------------------------------------------------------------------------------------------------
# tenants
# --------------------------------------------------------------------------------------------------

PLATFORMS = (
    "blogspot.com", "wordpress.com", "weebly.com", "github.io", "netlify.app", "vercel.app", "pages.dev", "web.app",
    "firebaseapp.com", "herokuapp.com", "glitch.me", "tumblr.com", "godaddysites.com", "webflow.io", "square.site",
    "azurewebsites.net", "workers.dev", "repl.co", "webnode.page", "jimdosite.com",
)
PLAIN_NAMES = (
    "plavorin", "tembruka", "ovaleth", "sidramo", "quorvane", "belmarix", "dunvaro", "kespalin", "morvetta", "runadiel",
    "fostrena", "galvumir", "hebrilos", "ivandrel", "joskamie", "kyrelune", "lomatriz", "nevabrok", "orlimeda", "pruvenka",
    "rastomil", "selduvar", "tilbrane", "umberlos", "vandrico", "wesmalin", "yorvatek", "zeblumar", "arkovien", "brenatol",
    "caldumir", "delvorna", "elbristo", "farnuvel", "gristamo", "holvanti", "istremal", "jandovir", "kolbrune", "lestamir",
)
TELLTALE_NAMES = (
    "secure-account-update", "verify-your-wallet", "signin-webmail-help", "konto-verifizieren-jetzt", "mi-cuenta-verificar",
    "compte-client-securise", "login-portal-support", "password-reset-desk", "billing-update-center", "account-unlock-team",
    "confirm-identity-now", "wallet-recover-help", "secure-banking-alert", "update-payment-info", "verify-mailbox-quota",
    "suspended-account-fix", "invoice-view-secure", "logon-office-portal", "authenticate-device", "credential-check-desk",
)
PAGES = (
    "/login", "/signin.html", "/account/verify", "/wp-login.php", "/secure/update.php?id=7731", "/auth/session", "/index.php?login=1",
    "/portal/signin", "/webmail/login.html", "/verify/identity", "/login.php", "/account/recover", "/billing/confirm.html",
    "/user/signin", "/sso/start", "/password/reset", "/client/login.aspx", "/auth/login?next=home", "/secure-login", "/customer/account",
)


def tenant_rows() -> list[list[str]]:
    rows = []
    for index, platform in enumerate(PLATFORMS):
        first, second = PLAIN_NAMES[2 * index], PLAIN_NAMES[2 * index + 1]
        rows.append([f"https://{first}.{platform}/", "phishing", "bare_plain", f"invented name without meaning on {platform}; bare address"])
        rows.append([f"https://{second}.{platform}/", "phishing", "bare_plain", f"invented name without meaning on {platform}; bare address"])
        rows.append([f"https://{TELLTALE_NAMES[index]}.{platform}/", "phishing", "bare_telltale", f"tell-tale words in the tenant's name on {platform}; bare address"])
        page_name = PLAIN_NAMES[(2 * index + 7) % len(PLAIN_NAMES)]
        rows.append([f"https://{page_name}-app.{platform}{PAGES[index]}", "phishing", "with_page", f"invented tenant on {platform} with a sign-in page"])
    return rows


# --------------------------------------------------------------------------------------------------
# look-alikes of names that are on no brand list
# --------------------------------------------------------------------------------------------------

# (look-alike host as it is written, the name it imitates, spelling in the file: "written" or "wire")
FOREIGN_LETTER = (
    ("wikipedіa.org", "wikipedia", "written"),  # Cyrillic i
    ("bооking.com", "booking", "wire"),  # two Cyrillic o
    ("wаlmart.com", "walmart", "written"),  # Cyrillic a
    ("alibаba.com", "alibaba", "wire"),
    ("zalаndo.de", "zalando", "written"),
    ("rеddit.com", "reddit", "wire"),  # Cyrillic e
    ("pintеrest.com", "pinterest", "written"),
    ("spаrkasse.de", "sparkasse", "wire"),
    ("cоmmerzbank.de", "commerzbank", "written"),  # Cyrillic o
    ("rаbobank.nl", "rabobank", "wire"),
    ("yаndex.ru", "yandex", "written"),
    ("lufthαnsa.com", "lufthansa", "wire"),  # Greek alpha
    ("expеdia.com", "expedia", "written"),
    ("vodаfone.de", "vodafone", "wire"),
)
DIGIT_SWAP = (
    ("b00king.com", "booking"), ("wa1mart.com", "walmart"), ("a1iexpress.com", "aliexpress"), ("za1ando.de", "zalando"),
    ("c1oudflare.com", "cloudflare"), ("k1arna.com", "klarna"), ("p0stbank.de", "postbank"), ("n0rdea.com", "nordea"),
    ("sh0pee.com", "shopee"), ("f1ipkart.com", "flipkart"), ("te1ekom.de", "telekom"), ("carref0ur.fr", "carrefour"),
)
LETTER_PAIR = (
    ("vvalmart.com", "walmart"), ("sarnsung.com", "samsung"), ("cornmerzbank.de", "commerzbank"), ("rnailchimp.com", "mailchimp"),
    ("vvestpac.com.au", "westpac"), ("svvedbank.se", "swedbank"), ("ernirates.com", "emirates"), ("tvvitch.tv", "twitch"),
    ("rnoneygram.com", "moneygram"), ("vvikipedia.org", "wikipedia"),
)
TYPO = (
    ("wikipedai.org", "wikipedia"), ("bookinng.com", "booking"), ("wallmart.com", "walmart"), ("aliexpres.com", "aliexpress"),
    ("zalanddo.de", "zalando"), ("alegro.pl", "allegro"), ("rakutten.co.jp", "rakuten"), ("samsumg.com", "samsung"),
    ("cloudfalre.com", "cloudflare"), ("pintrest.com", "pinterest"), ("sparkase.de", "sparkasse"), ("unicredti.it", "unicredit"),
    ("scotiabnak.com", "scotiabank"), ("hostingerr.com", "hostinger"), ("swisscomm.ch", "swisscom"), ("mediamarkkt.de", "mediamarkt"),
    ("trivaggo.com", "trivago"), ("ryanairr.com", "ryanair"), ("deliverooo.co.uk", "deliveroo"), ("payoneeer.com", "payoneer"),
)
MIXED_ALPHABET = (
    "nordwаld-kredit.de", "mеin-kundenportal.de", "clientе-espace.fr", "bancо-digital-net.es", "sеrvizio-clienti.it",
    "kundеnservice-online.at", "myаccess-portal.com", "hеlpdesk-center.net",
)
LOOKALIKE_PATHS = ("/login", "/signin", "/account/login", "/konto/anmelden", "/secure/login.php", "/auth")


def lookalike_rows() -> list[list[str]]:
    rows = []

    def add(host: str, category: str, note: str, number: int) -> None:
        rows.append([f"https://{host}/", "phishing", category, f"{note}; bare address"])
        rows.append([f"https://{host}{LOOKALIKE_PATHS[number % len(LOOKALIKE_PATHS)]}", "phishing", category, f"{note}; sign-in path"])

    for number, (host, name, spelling) in enumerate(FOREIGN_LETTER):
        shown = host if spelling == "written" else idn.to_wire(host)
        add(shown, "foreign_letter", f"'{name}' with a letter of another alphabet ({spelling} spelling)", number)
    for number, (host, name) in enumerate(DIGIT_SWAP):
        add(host, "digit_swap", f"'{name}' with a digit in place of a letter", number)
    for number, (host, name) in enumerate(LETTER_PAIR):
        add(host, "letter_pair", f"'{name}' with two letters in place of one", number)
    for number, (host, name) in enumerate(TYPO):
        add(host, "typo", f"'{name}' with one typing error", number)
    for number, host in enumerate(MIXED_ALPHABET):
        add(host if number % 2 == 0 else idn.to_wire(host), "mixed_alphabet", "made-up name with one letter of another alphabet", number)
    return rows


# --------------------------------------------------------------------------------------------------
# checks and writing
# --------------------------------------------------------------------------------------------------


def _check(tenants: list[list[str]], lookalikes: list[list[str]]) -> None:
    for url, *_ in tenants + lookalikes:
        if not features.validate_url(url).ok:
            raise SystemExit(f"not an analysable URL: {url!r}")
    if len({row[0] for row in tenants}) != len(tenants) or len({row[0] for row in lookalikes}) != len(lookalikes):
        raise SystemExit("an address occurs twice")
    for platform in PLATFORMS:
        if hosting.user_content_platform(f"example.{platform}") is None:
            raise SystemExit(f"{platform} is not a platform of the v1.2 list; the tenant set is about listed platforms")
    for name in PLAIN_NAMES:
        values = features.extract_features(f"https://{name}.example.org/")
        if values["n_suspicious_words_host"] or values["brand_in_subdomain"] or values["brand_typo"]:
            raise SystemExit(f"the plain name {name!r} holds a sign-in word or reads as a brand")
    listed = set(config.BRANDS) | set().union(*config.BRANDS.values())
    for group in (FOREIGN_LETTER, DIGIT_SWAP, LETTER_PAIR, TYPO):
        for entry in group:
            if entry[1] in listed:
                raise SystemExit(f"{entry[1]!r} is on the brand list; this set is about names that are not")
    for url, _, category, _ in lookalikes:
        values = features.extract_features(url)
        fired = [name for name in ("brand_in_domain", "brand_in_subdomain", "brand_typo", "brand_in_path") if values[name]]
        if fired:
            raise SystemExit(f"{url!r} fires {fired} with the brand list of v1.2; it does not belong in this set")
        kind = idn.host_kind(features.parse_url(url).host)
        if category in ("foreign_letter", "mixed_alphabet") and kind != "lookalike":
            raise SystemExit(f"{url!r} should mix alphabets in one label, but reads as {kind!r}")


def main() -> int:
    sys.stdout.reconfigure(errors="backslashreplace")
    if config.MODEL_VERSION != "1.2":
        print(f"the code is version {config.MODEL_VERSION}; the sets are written and checked with the code of 1.2 only")
        return 1
    targets = config.TARGETED_SETS_V13
    existing = [path.name for path in targets.values() if path.exists()]
    if existing:
        print(f"{', '.join(existing)} already exist; the sets are frozen and are not overwritten")
        return 1
    tenants, lookalikes = tenant_rows(), lookalike_rows()
    _check(tenants, lookalikes)
    for name, rows in (("tenant_names", tenants), ("lookalike_unlisted", lookalikes)):
        with open(targets[name], "w", encoding="utf-8", newline="") as handle:
            writer = csv.writer(handle, lineterminator="\n")
            writer.writerow(["url", "label", "category", "note"])
            writer.writerows(rows)
        counts: dict[str, int] = {}
        for row in rows:
            counts[row[2]] = counts.get(row[2], 0) + 1
        print(f"{targets[name].name}: {len(rows)} rows {counts}, SHA-256 {sha256_file(targets[name])}")
    return 0


if __name__ == "__main__":
    raise SystemExit(main())

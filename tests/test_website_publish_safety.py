"""Regression guards for main:website/ publish safety (WOR-737).

Production GitHub Pages deploys from ``website/`` on ``main``. Internal
research, planning, prompts, and adversarial review material must never
ship in that tree.
"""

from __future__ import annotations

from pathlib import Path
import re

REPO_ROOT = Path(__file__).resolve().parent.parent
WEBSITE = REPO_ROOT / "website"

# Explicit publish allowlist — new public assets must be added here deliberately.
ALLOWED_RELATIVE_PATHS = frozenset(
    {
        ".well-known/security.txt",
        "fonts/Inter-italic-latin-ext.woff2",
        "fonts/Inter-italic-latin.woff2",
        "fonts/Inter-normal-latin-ext.woff2",
        "fonts/Inter-normal-latin.woff2",
        "fonts/JetBrainsMono-normal-latin-ext.woff2",
        "fonts/JetBrainsMono-normal-latin.woff2",
        "fonts/OFL-Inter.txt",
        "fonts/OFL-JetBrainsMono.txt",
        "fonts/fonts.css",
        "CNAME",
        "android-chrome-192x192.png",
        "android-chrome-512x512.png",
        "apple-touch-icon.png",
        "blog/blog.js",
        "blog/index.html",
        "coming-soon.html",
        "favicon-16x16.png",
        "favicon-32x32.png",
        "favicon.ico",
        "favicon.png",
        "features.html",
        "hero.png",
        "homepage.js",
        "how-it-works.html",
        "index.html",
        "legal.css",
        "license.html",
        "llms.txt",
        "logo-transparent.png",
        "meme-jenga.png",
        "meme-llm-tower.png",
        "memes.html",
        "news-feed.js",
        "news-feed.json",
        "og-image.png",
        "privacy.html",
        "red/claims.html",
        "red/incidents.html",
        "red/index.html",
        "red/posts/axios-rat.html",
        "red/posts/bitwarden-cli-npm.html",
        "red/posts/github-action-secrets.html",
        "red/posts/package-before-build.html",
        "red/posts/post.css",
        "red/posts/shai-hulud.html",
        "red/posts/trapdoor.html",
        "red/red-posts.js",
        "red/security-model.html",
        "robots.txt",
        "security.html",
        "site.webmanifest",
        "sitemap.xml",
        "terms.html",
    }
)

PROHIBITED_PATHS = [
    WEBSITE / "research",
    WEBSITE / "adversarial",
    WEBSITE / "ARCHITECTURE.md",
    WEBSITE / "security-model.md",
    WEBSITE / "risk-key-material-in-python-memory.md",
    WEBSITE / "DOMAIN_PLAN.md",
    WEBSITE / "PROTOCOL.md",
    WEBSITE / "install-openclaw.md",
    WEBSITE / "news-feed.md",
    WEBSITE / "superpowers",
    WEBSITE / "planning",
    WEBSITE / ".planning",
]

TEXT_SUFFIXES = {".css", ".html", ".js", ".json", ".md", ".txt", ".xml", ""}

DISCOVERY_SURFACE_PATHS = (
    WEBSITE / "sitemap.xml",
    WEBSITE / "llms.txt",
    WEBSITE / "robots.txt",
)

EXTRA_REFERENCE_NEEDLES = (
    ".planning/",
    "ROADMAP.md",
    "worthless" + "-" + "cloud",
    "PROTOCOL.md",
    "install-openclaw.md",
    "news-feed.md",
)

REQUIRED_LAUNCH_URLS = {
    "https://wless.io/",
    "https://wless.io/features.html",
    "https://wless.io/how-it-works.html",
    "https://wless.io/blog/",
    "https://wless.io/red/",
    "https://wless.io/red/posts/package-before-build.html",
    "https://wless.io/red/posts/bitwarden-cli-npm.html",
    "https://wless.io/red/posts/axios-rat.html",
    "https://wless.io/red/posts/trapdoor.html",
    "https://wless.io/red/posts/shai-hulud.html",
    "https://wless.io/red/posts/github-action-secrets.html",
    "https://wless.io/privacy.html",
    "https://wless.io/terms.html",
    "https://wless.io/security.html",
    "https://wless.io/license.html",
    "https://wless.io/memes.html",
}

LEGAL_LINK_TARGETS = (
    "privacy.html",
    "terms.html",
    "security.html",
    "license.html",
)


def _prohibited_reference_needles() -> tuple[str, ...]:
    needles: list[str] = []
    for path in PROHIBITED_PATHS:
        if not path.suffix:
            segment = path.name
            needles.extend(
                (
                    f"website/{segment}/",
                    f"website/{segment}",
                    f"/{segment}/",
                    f"/{segment}",
                    f"wless.io/{segment}/",
                    f"wless.io/{segment}",
                    f'href="/{segment}',
                    f"href='/{segment}",
                )
            )
            continue

        rel = path.relative_to(WEBSITE).as_posix()
        needles.extend(
            (
                rel,
                f"website/{rel}",
                f"/{rel}",
                f"wless.io/{rel}",
                f'href="/{rel}',
                f"href='/{rel}",
            )
        )

    return tuple(dict.fromkeys(needles))


def _internal_url_fragments() -> tuple[str, ...]:
    fragments: list[str] = []
    for path in PROHIBITED_PATHS:
        if not path.suffix:
            fragments.append(f"/{path.name}/")
            fragments.append(f"/{path.name}")
            continue
        rel = path.relative_to(WEBSITE).as_posix()
        fragments.append(rel)
        fragments.append(f"/{rel}")
    return tuple(dict.fromkeys(fragments))


def _public_text_files() -> list[Path]:
    files: list[Path] = []
    for path in WEBSITE.rglob("*"):
        if path.is_file() and path.suffix in TEXT_SUFFIXES:
            path.read_text(encoding="utf-8")
            files.append(path)
    return sorted(files)


def test_website_tree_matches_publish_allowlist() -> None:
    actual = {path.relative_to(WEBSITE).as_posix() for path in WEBSITE.rglob("*") if path.is_file()}
    unexpected = sorted(actual - ALLOWED_RELATIVE_PATHS)
    missing = sorted(ALLOWED_RELATIVE_PATHS - actual)

    assert unexpected == [], f"Unexpected publish files: {unexpected}"
    assert missing == [], f"Allowlist entries missing from tree: {missing}"


def test_website_tree_contains_no_public_markdown() -> None:
    markdown_files = sorted(
        path.relative_to(REPO_ROOT).as_posix() for path in WEBSITE.rglob("*.md") if path.is_file()
    )

    assert markdown_files == []


def test_website_tree_excludes_internal_planning_sources() -> None:
    offenders = [
        path.relative_to(REPO_ROOT).as_posix()
        for path in PROHIBITED_PATHS
        if path.is_file() or (path.is_dir() and any(path.rglob("*")))
    ]

    assert offenders == []


def test_website_discovery_surfaces_match_launch_policy() -> None:
    sitemap = (WEBSITE / "sitemap.xml").read_text(encoding="utf-8")
    robots = (WEBSITE / "robots.txt").read_text(encoding="utf-8")
    llms = (WEBSITE / "llms.txt").read_text(encoding="utf-8")

    assert "User-agent: *" in robots
    assert "Allow: /" in robots
    assert "Sitemap: https://wless.io/sitemap.xml" in robots

    for url in REQUIRED_LAUNCH_URLS:
        assert url in sitemap

    assert "https://wless.io/red/claims.html" not in sitemap
    assert "https://wless.io/red/incidents.html" not in sitemap
    assert "https://wless.io/red/security-model.html" not in sitemap

    discovery_text = "\n".join((sitemap, robots, llms))
    for stale_path in ("PROTOCOL.md", "install-openclaw.md", "news-feed.md"):
        assert stale_path not in discovery_text


def test_website_security_txt_is_rfc9116_public_surface() -> None:
    security_txt = (WEBSITE / ".well-known" / "security.txt").read_text(encoding="utf-8")

    assert "Contact: mailto:security@wless.io" in security_txt
    assert (
        "Contact: https://github.com/oblangatas/worthless/security/advisories/new" in security_txt
    )
    assert "Expires:" in security_txt
    assert "Canonical: https://wless.io/.well-known/security.txt" in security_txt
    assert "Policy: https://wless.io/security.html" in security_txt


def test_website_homepage_launch_affordances_survive_promotion() -> None:
    index = (WEBSITE / "index.html").read_text(encoding="utf-8")
    primary_nav = re.search(
        r'<nav class="nav" aria-label="Primary">(?P<nav>.*?)</nav>',
        index,
        re.DOTALL,
    )
    assert primary_nav, "homepage must expose a primary navigation block"
    primary_nav_html = primary_nav.group("nav")

    assert "curl -sSL https://worthless.sh | sh" in index
    assert 'href="https://docs.wless.io/"' in primary_nav_html
    assert 'href="blog/index.html"' in primary_nav_html
    assert 'href="red/index.html"' in primary_nav_html
    assert 'href="memes.html"' in primary_nav_html
    assert 'href="#early-access"' in primary_nav_html
    assert 'href="https://ko-fi.com/shacharme"' in primary_nav_html
    assert '<span class="scroll-hint__text">Follow the leak</span>' in index
    assert "Hosted Worthless" in index
    assert "A separate managed product we're exploring for later" in index
    assert "not the open-source tool on this page" in index


def test_website_never_names_a_cli_version() -> None:
    """The site must not print a Worthless version number.

    The CLI ships every couple of weeks and the site is frozen between
    releases, so any version on it is stale within days: the June copy said
    v0.3.8 while 0.3.14 was on PyPI. Decision (WOR-946, 2026-10-15): delete the
    number instead of chasing it. Third-party versions in the Red Blog (e.g.
    Bitwarden's 2026.4.0) are fine -- they carry no "v" prefix and aren't 0.x.
    """
    # The one allowed tag: the audit prompt's link to the released installer.
    hits = _site_text_hits(r"(?<!worthless/)\bv\d+\.\d+\.\d+\b|\bversion 0\.\d+")
    assert not hits, f"version-style text on the site: {hits}"


def test_ai_audit_reads_the_installer_that_actually_runs() -> None:
    """`curl worthless.sh` runs the released installer; browsers and AI fetchers
    get an HTML page from that host, and `main` can differ from the release.
    So the "Audit the installer with AI" prompt must point at a release tag,
    never at main (checked 2026-11-24: the v0.3.18 tag file is byte-identical
    to what curl receives)."""
    js = (WEBSITE / "homepage.js").read_text(encoding="utf-8")
    assert "/main/install.sh" not in js, "the audit prompt must not read main"
    assert re.search(
        r"raw\.githubusercontent\.com/oblangatas/worthless/v\d+\.\d+\.\d+/install\.sh", js
    )


def test_website_drops_claims_the_cli_does_not_keep() -> None:
    """Phrases retired because the published CLI contradicts them (WOR-946).

    Proven against the released CLI in containers by
    tests/test_site_claims_match_cli.py: `unlock` leaves the proxy running, the
    real key is never stored, a shard keeps the provider prefix and length, and
    a Gemini key is skipped and left as plaintext. The split is format-preserving
    modular arithmetic (crypto/splitter.py), not XOR, and the product's word for
    a key half is "shard".
    """
    retired = (
        r"\bXOR\b|Proxy gone|proxy stopped|stored encrypted locally"
        r"|reveals nothing|reveals zero bits|wrls_share|Two commands|key\(s\) protected"
        # The noun for a key half, not the verb ("share it" is fine).
        r"|\bshares\b|\b(?:a|the|other|one|stored|each|first|second) share\b"
        r"|\bshare (?:useless|reveals|that)\b"
        # Pointers to the repo were labelled as proof; they're "How to check" now.
        r"|Proof hook"
    )
    hits = _site_text_hits(retired)
    assert not hits, f"retired claims on the site: {hits}"

    index = (WEBSITE / "index.html").read_text(encoding="utf-8")
    gemini_row = index[index.index("<strong>GEMINI_API_KEY</strong>") :][:200]
    assert "Not supported yet" in gemini_row, "the homepage must not show Gemini as protected"


def test_website_legal_pages_match_the_owner_decisions() -> None:
    """Legal-page decisions from the WOR-757 legal panel, applied in WOR-946.

    The Terms cover the website only; the software is AGPL-3.0-only and nobody
    has to accept the Terms to use it. The commercial-license pitch is cut. The
    privacy page names every service a visitor's browser contacts.
    """
    terms = (WEBSITE / "terms.html").read_text(encoding="utf-8")
    assert "These Terms cover the wless.io website only." in terms
    assert "you need not accept these Terms to use, modify or share it" in terms

    hits = _site_text_hits(
        r"Shard C\b|never leave your control|commercial licen|third-party JavaScript by default"
    )
    assert not hits, f"retired legal wording on the site: {hits}"

    privacy = (WEBSITE / "privacy.html").read_text(encoding="utf-8")
    for service in ("GitHub Pages", "Cloudflare", "gist.githubusercontent.com"):
        assert service in privacy, f"privacy.html must name {service}"
    # 2026-11-26: fonts are self-hosted, so no visitor IP goes to Google.
    hits = _site_text_hits(r"fonts\.(googleapis|gstatic)\.com")
    assert not hits, f"site still loads Google Fonts: {hits[:3]}"


def test_privacy_analytics_claim_matches_the_site() -> None:
    """No analytics run on wless.io (Cloudflare proxy off 2026-11-26, and no
    off-host script may load), so the privacy page must not claim any."""
    privacy = (WEBSITE / "privacy.html").read_text(encoding="utf-8")
    assert "Web Analytics" not in privacy, "privacy page claims analytics the site doesn't run"


def test_site_names_the_operator_by_handle_only() -> None:
    """Owner decision 2026-11-26: the site names the operator by the GitHub
    handle, never the legal name or town, and never as a registered business."""
    hits = _site_text_hits(r"Mendelowitz|Herzliya|sole proprietor")
    assert not hits, f"operator identity leaked on the site: {hits}"


def test_pages_load_no_subresources_from_other_hosts() -> None:
    """2026-11-26: a visitor's browser fetches styles, scripts and fonts only
    from wless.io. Links are fine; loads are not (the privacy page lists the
    one runtime fetch, the gist news feed in news-feed.js)."""
    off_host = re.compile(r"""(?:href|src)\s*=\s*["'](?:https?:)?//""", re.IGNORECASE)
    loading_rel = re.compile(
        r"""rel\s*=\s*["'](?:stylesheet|preconnect|preload|dns-prefetch|modulepreload)""",
        re.IGNORECASE,
    )
    css_load = re.compile(
        r"""@import\s+(?:url\()?["']?(?:https?:)?//|url\(\s*["']?(?:https?:)?//""", re.IGNORECASE
    )
    hits = []
    for p in sorted(WEBSITE.rglob("*")):
        if p.suffix not in {".html", ".css"}:
            continue
        text = p.read_text(encoding="utf-8")
        for tag in re.findall(r"<(?:link|script)\b[^>]*>", text, re.IGNORECASE):
            is_load = tag.lower().startswith("<script") or loading_rel.search(tag)
            if is_load and off_host.search(tag):
                hits.append(f"{p.relative_to(WEBSITE)}: {tag[:70]}")
        hits += [f"{p.relative_to(WEBSITE)}: {m.group(0)}" for m in css_load.finditer(text)]
    assert not hits, f"page loads a resource from another host: {hits[:5]}"


def test_homepage_connects_the_maintainer_handles() -> None:
    """WOR-950 (owner decision 2026-10-15): link the GitHub and Ko-fi handles so
    visitors can tell they're the same maintainer; no real name on the homepage."""
    footer = (WEBSITE / "index.html").read_text(encoding="utf-8").split('class="footer-bottom"')[1]
    footer = footer.split("</div>")[0]
    assert 'href="https://github.com/oblangatas"' in footer
    assert 'href="https://ko-fi.com/shacharme"' in footer


def test_website_ships_no_drafts_and_busts_the_old_feed_script() -> None:
    """WOR-946 publish hygiene.

    Unpublished Red Blog drafts were hidden with `published: false` but still
    readable in page source. And the live site already serves a different
    news-feed.js with max-age=14400, so the new page must request it under a new
    URL or returning visitors run the old script for up to four hours.
    """
    red_posts = (WEBSITE / "red" / "red-posts.js").read_text(encoding="utf-8")
    assert "published: false" not in red_posts, "draft posts must not ship in page source"
    index = (WEBSITE / "index.html").read_text(encoding="utf-8")
    assert '<script src="news-feed.js?v=' in index, "news-feed.js needs a cache-busting query"


def _site_text_hits(pattern: str) -> list[str]:
    banned = re.compile(pattern, re.IGNORECASE)
    return [
        f"{path.relative_to(WEBSITE)}: {match.group(0)}"
        for path in sorted(WEBSITE.rglob("*"))
        if path.suffix in {".html", ".js", ".css", ".txt", ".json", ".xml"}
        for match in banned.finditer(path.read_text(encoding="utf-8"))
    ]


def test_website_waitlist_processing_is_disclosed_and_scoped() -> None:
    """Owner decision 2026-11-26: keep the Tally waitlist under the handle, and
    disclose it fully (EU storage, voluntary, consent, 24-month deletion)."""
    index = (WEBSITE / "index.html").read_text(encoding="utf-8")
    coming_soon = (WEBSITE / "coming-soon.html").read_text(encoding="utf-8")
    privacy = (WEBSITE / "privacy.html").read_text(encoding="utf-8")
    assert "https://tally.so/r/WOpNVL" in index
    assert "https://tally.so/r/WOpNVL" in coming_soon
    assert "Hosted Worthless is a separate managed product being explored for later" in coming_soon
    for phrase in (
        "Tally BV, Ghent, Belgium",
        "https://tally.so/help/privacy-policy",
        "only the email address you enter",
        "joining is voluntary",
        "24 months after you joined",
    ):
        assert phrase in privacy, phrase
    # Notice at the point of collection (Israel PPL s.11): every waitlist button
    # sits next to a link to the waitlist section of the privacy page.
    assert 'id="the-optional-waitlist"' in privacy
    for page, html in (("index.html", index), ("coming-soon.html", coming_soon)):
        after_button = html.split("https://tally.so/r/WOpNVL", 1)[1][:400]
        assert 'href="privacy.html#the-optional-waitlist"' in after_button, page


def test_every_public_html_page_links_legal_footer_cluster() -> None:
    offenders: list[str] = []
    for path in sorted(WEBSITE.rglob("*.html")):
        text = path.read_text(encoding="utf-8")
        missing = [target for target in LEGAL_LINK_TARGETS if target not in text]
        if missing:
            offenders.append(f"{path.relative_to(REPO_ROOT).as_posix()}: {missing}")

    assert offenders == []


def test_website_text_files_do_not_reference_internal_paths() -> None:
    needles = _prohibited_reference_needles() + EXTRA_REFERENCE_NEEDLES
    offenders: list[str] = []
    for path in _public_text_files():
        text = path.read_text(encoding="utf-8")
        for needle in needles:
            if needle in text:
                offenders.append(f"{path.relative_to(REPO_ROOT).as_posix()}: {needle}")
                break

    assert offenders == []


def test_website_discovery_surfaces_exclude_internal_urls() -> None:
    fragments = _internal_url_fragments()
    offenders: list[str] = []
    for path in DISCOVERY_SURFACE_PATHS:
        text = path.read_text(encoding="utf-8")
        for fragment in fragments:
            if fragment in text:
                offenders.append(f"{path.relative_to(REPO_ROOT).as_posix()}: {fragment}")
                break

    assert offenders == []

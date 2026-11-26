from html.parser import HTMLParser


class PageInspector(HTMLParser):
    def __init__(self):
        super().__init__(convert_charrefs=True)
        self.in_title = False
        self.title_parts = []
        self.forms = []
        self.password_fields = 0
        self.link_candidates = []
        self.active_link = None
        self.anchor_count = 0
        self.link_limit = 100
        self.base_href_present = False

    def handle_starttag(self, tag, attrs):
        attributes = dict(attrs)

        if tag == "base" and "href" in attributes:
            self.base_href_present = True

        if tag == "a":
            self.active_link = None
            href = attributes.get("href")
            if href is not None:
                self.anchor_count += 1
                if len(self.link_candidates) < self.link_limit:
                    entry = {"raw_href": href, "text_parts": []}
                    self.link_candidates.append(entry)
                    self.active_link = entry

        if tag == "title":
            self.in_title = True

        if tag == "form":
            self.forms.append({
                "action": attributes.get("action"),
                "method": (attributes.get("method") or "get").upper(),
            })

        if tag == "input":
            input_type = (attributes.get("type") or "").strip().lower()
            if input_type == "password":
                self.password_fields += 1

    def handle_endtag(self, tag):
        if tag == "a":
            self.active_link = None
        if tag == "title":
            self.in_title = False

    def handle_data(self, data):
        if self.active_link is not None:
            self.active_link["text_parts"].append(data)
        if self.in_title:
            self.title_parts.append(data)


def inspect_html(html):
    parser = PageInspector()
    parser.feed(html)
    parser.close()

    title = " ".join("".join(parser.title_parts).split())
    links = []
    keywords = ("login", "log-in", "log in", "signin", "sign-in", "sign in")
    for entry in parser.link_candidates:
        text = " ".join("".join(entry["text_parts"]).split())
        searchable = (entry["raw_href"] + " " + text).casefold()
        matches = [word for word in keywords if word in searchable]
        links.append({
            "raw_href": entry["raw_href"],
            "link_text": text,
            "possible_login_link": bool(matches),
            "matched_keywords": matches,
            "visited": False,
        })
    return {
        "page_title": title or None,
        "link_candidates": links,
        "anchors_observed": parser.anchor_count,
        "link_limit": parser.link_limit,
        "links_omitted_due_to_limit": max(
            0, parser.anchor_count - parser.link_limit
        ),
        "base_href_present": parser.base_href_present,
        "link_coverage": (
            "Up to 100 anchor hrefs from inspected HTML. "
            "Raw references only; not resolved, scope-checked, or visited. "
            "Login labels use keyword hints, not confirmed page content."
        ),
        "form_count": len(parser.forms),
        "forms": parser.forms,
        "password_field_count": parser.password_fields,
        "possible_login_page": parser.password_fields > 0,
        "coverage": "Static HTML only; JavaScript was not executed.",
        "note": (
            "A password field may belong to login, registration, or password "
            "change. Authentication functionality was not tested. "
            "Form actions are recorded as supplied, not visited."
        ),
    }

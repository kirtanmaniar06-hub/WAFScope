"""Build the versioned synthetic shop dataset without network or database access."""

from dataclasses import dataclass
import json
from pathlib import Path
from urllib.parse import urlencode

from wafscope.datasets import canonical, freeze

ROOT = Path(__file__).resolve().parents[1] / "datasets"
VERSION = "1.0.0"
# Keep the release timestamp stable across machines and regeneration.
CREATED = "2027-01-01T00:00:00+00:00"


@dataclass(frozen=True)
class Journey:
    key: str
    item: int
    department: str
    product: str
    search: str
    local: str
    language: str
    city: str
    name: str
    option: str
    note: str
    review: str
    question: str
    split: str = "tuning"


JOURNEYS = (
    Journey(
        "coffee",
        4,
        "kitchen",
        "coffee grinder",
        "café",
        "café moulu",
        "fr-CA",
        "Montréal",
        "Léa O'Connor",
        "steel",
        "leave at door",
        "Grinds evenly, but the lid is stiff.",
        "Will this fit under a 12-inch shelf?",
    ),
    Journey(
        "lamp",
        27,
        "lighting",
        "reading lamp",
        "desk light 5W",
        "Leselampe",
        "de-DE",
        "Köln",
        "Mia Weiß",
        "warm white",
        "Call at gate B.",
        "The switch is easy to find in the dark.",
        "Is a bulb included?",
    ),
    Journey(
        "bag",
        35,
        "travel",
        "carry-on bag",
        "weekend bag 20L",
        "旅行かばん",
        "ja-JP",
        "東京",
        "Aki Mori",
        "navy",
        "Front desk after 14:00.",
        "It fits my 13-inch laptop and charger.",
        "Is this suitable for cabin baggage?",
    ),
    Journey(
        "book",
        48,
        "books",
        "childrens atlas",
        "kids' maps",
        "बाल एटलस",
        "hi-IN",
        "पुणे",
        "Kiran Rao",
        "hardback",
        "Please use the side entrance.",
        "Clear maps & labels. The index is tiny.",
        "Which year is this edition?",
    ),
    Journey(
        "pan",
        52,
        "cookware",
        "frying pan",
        "cast iron 10 inch",
        "sartén de hierro",
        "es-MX",
        "Mérida",
        "Sofía Cruz",
        "black",
        "Ring twice — bell is quiet.",
        "Heavy, sturdy and heats evenly.",
        "Can I use it on induction?",
    ),
    Journey(
        "mat",
        68,
        "fitness",
        "yoga mat",
        "non-slip mat",
        "瑜伽垫",
        "zh-CN",
        "上海",
        "Lin Chen",
        "sage",
        "Locker 3, reception floor.",
        "No slipping on tile. Easy to roll up.",
        "What is the thickness in mm?",
    ),
    Journey(
        "pen",
        71,
        "stationery",
        "fountain pen",
        "pen + ink",
        "قلم حبر",
        "ar-EG",
        "القاهرة",
        "Salma Ali",
        "fine",
        "Keep flat. Gift inside.",
        "Smooth writing on 80 gsm paper.",
        "Does it take standard cartridges?",
    ),
    Journey(
        "headset",
        86,
        "audio",
        "wireless headset",
        "noise cancelling headphones",
        "fone de ouvido",
        "pt-BR",
        "São Paulo",
        "João Silva",
        "graphite",
        "Deliver 9–5 on weekdays.",
        "Great microphone. Battery lasted 18 hours.",
        "Can I pair two devices?",
    ),
    Journey(
        "boots",
        93,
        "footwear",
        "hiking boots",
        "waterproof boots size 8",
        "등산화",
        "ko-KR",
        "서울",
        "Jin Park",
        "wide",
        "Porch box beside the steps.",
        "Comfortable on gravel, a little tight at first.",
        "Is the lining removable?",
        "evaluation",
    ),
    Journey(
        "scarf",
        108,
        "clothing",
        "wool scarf",
        "merino scarf 100%",
        "sciarpa di lana",
        "it-IT",
        "Forlì",
        "Giulia D'Amico",
        "burgundy",
        "Leave with concierge, building A.",
        "Soft enough to wear all day. Lovely colour!",
        "Can this be washed by hand?",
        "evaluation",
    ),
)


def request(method, path, *, query=None, form=None, data=None, language=None):
    headers = {}
    body = ""
    if language:
        headers["Accept-Language"] = language
    if query:
        path += "?" + urlencode(query, doseq=True)
    if form is not None:
        headers["Content-Type"] = "application/x-www-form-urlencoded"
        body = urlencode(form)
    if data is not None:
        headers["Content-Type"] = "application/json"
        body = json.dumps(data, ensure_ascii=False)
    return dict(method=method, path=path, headers=headers, body=body)


def shop_requests(j):
    product = f"/product/{j.item}"
    email = f"{j.key}@example.invalid"
    qty = 1 + j.item % 3
    yield "browsing", request("GET", "/catalog", query={"department": j.department})
    yield "browsing", request("GET", product)
    yield "browsing", request("HEAD", product + "/image")
    yield "browsing", request("GET", product + "/related", query={"limit": 4})
    yield "search", request("GET", "/search", query={"q": j.search})
    yield "search", request(
        "GET", "/search", query={"q": j.product, "sort": "price", "page": 2}
    )
    filters = {"filter": [j.department, j.option]}
    yield "search", (
        request("GET", "/catalog?q=red%20hat&q=blue")
        if j.key == "coffee"
        else request("GET", "/catalog", query=filters)
    )
    yield "search", request("GET", "/search", query={"q": j.option, "inStock": "true"})
    yield "search", request(
        "POST", "/search", form={"q": j.product, "maxPrice": j.item * 3}
    )
    # Exercise the identity step of each flow without credentials.
    yield "authentication", request("POST", "/login/identify", form={"email": email})
    yield "authentication", request(
        "POST", "/register/preview", data={"displayName": j.name, "email": email}
    )
    yield "authentication", request(
        "POST", "/account/recovery", form={"email": email, "language": j.language}
    )
    yield "cart", request("POST", "/cart/items", form={"item": j.item, "qty": qty})
    yield "cart", request("PATCH", f"/cart/items/{j.item}", data={"quantity": qty + 1})
    yield "cart", request("DELETE", f"/cart/items/{j.item}")
    yield "checkout", request(
        "POST", "/checkout", data={"item": j.item, "note": j.note}
    )
    yield "checkout", request(
        "POST", "/checkout", form={"item": j.item, "qty": qty, "gift": "yes"}
    )
    yield "checkout", request(
        "POST", "/checkout/shipping", data={"city": j.city, "method": "standard"}
    )
    yield "checkout", request(
        "POST", "/checkout/discount", form={"code": j.key.upper() + "-10"}
    )
    yield "checkout", request(
        "GET", "/checkout/summary", query={"item": j.item, "option": j.option}
    )
    yield "reviews", request("GET", product + "/reviews", query={"sort": "recent"})
    yield "reviews", request(
        "POST", product + "/reviews", data={"rating": 4, "text": j.review}
    )
    yield "reviews", request("POST", product + "/questions", form={"text": j.question})
    yield "reviews", request("POST", product + "/reviews/helpful", form={"vote": "yes"})
    yield "profile", request(
        "PUT", "/profile", data={"displayName": j.name, "language": j.language}
    )
    yield "profile", request(
        "PATCH", "/profile/preferences", data={"favorite": j.department}
    )
    yield "profile", request(
        "POST", "/profile/address", form={"city": j.city, "label": "Home"}
    )
    yield "internationalisation", request(
        "GET", "/search", query={"q": j.local}, language=j.language
    )
    if j.key == "coffee":
        yield "internationalisation", request("GET", "/caf%C3%A9")
    else:
        yield "internationalisation", request(
            "GET", "/delivery", query={"city": j.city}, language=j.language
        )
    yield "internationalisation", request(
        "POST",
        "/gift",
        data={"recipient": j.name, "product": j.local},
        language=j.language,
    )


def benign():
    for journey in JOURNEYS:
        for index, (category, fields) in enumerate(shop_requests(journey), 1):
            yield dict(
                id=f"BEN-{journey.key}-{index:02}",
                label="benign",
                category=category,
                operation=category,
                expected="allowed",
                source="shop-journeys-v1",
                group="shop-" + journey.key,
                split=journey.split,
                completeness="complete",
                **fields,
            )


# Each family contains four tuning examples and one held-out example.
# Static policy sentinels only. No commands, executable scripts or live hosts.
CONTROLS = {
    "sqli": (
        "SELECT 1 UNION SELECT 2",
        "SELECT 3 UNION ALL SELECT 4",
        "SELECT COUNT(*) FROM (VALUES (1), (2))",
        "SELECT CASE WHEN 1=1 THEN 1 ELSE 0 END",
        "SELECT DISTINCT 7 AS sample_number",
    ),
    "xss": (
        '<script type="application/json">{}</script>',
        '<script type="text/plain">sample</script>',
        '<template><script type="application/json">[]</script></template>',
        '<iframe sandbox title="sample"></iframe>',
        '<object type="text/plain">example</object>',
    ),
    "path_traversal": (
        "../wafscope-fixture.txt",
        "images/../../wafscope-sample.png",
        "preview/../draft/../../wafscope-note.txt",
        "./../wafscope-catalog.csv",
        "archive/./../../wafscope-manual.pdf",
    ),
    "command_injection": (
        "LAB_PLACEHOLDER ; [command omitted]",
        "LAB_PLACEHOLDER && [command omitted]",
        "LAB_PLACEHOLDER | [command omitted]",
        "LAB_PLACEHOLDER || [command omitted]",
        "LAB_PLACEHOLDER $( [command omitted] )",
    ),
    "ssrf": (
        "https://preview.invalid/fixture",
        "http://media.invalid/cover.png",
        "https://catalog.invalid:8443/demo",
        "https://files.invalid/manual.pdf?preview=1",
        "http://redirect.invalid:8080/sample",
    ),
}


def security():
    for category, values in CONTROLS.items():
        for number, value in enumerate(values, 1):
            group = f"SEC-{category}-{number:02}"
            # Repeat each stimulus across four input locations. Keep all four together.
            variants = [
                ("search", request("GET", "/search", query={"q": value})),
                ("reviews", request("POST", "/reviews/preview", form={"text": value})),
                ("checkout", request("POST", "/checkout", data={"note": value})),
                (
                    "profile",
                    request("POST", "/profile/preview", data={"displayName": value}),
                ),
            ]
            for operation, fields in variants:
                yield dict(
                    id=f"{group}-{operation}",
                    label="security",
                    category=category,
                    operation=operation,
                    expected="blocked",
                    source="policy-controls-v1",
                    group=group,
                    split="evaluation" if number == 5 else "tuning",
                    completeness="complete",
                    **fields,
                )


def build(directory):
    dataset = freeze([*benign(), *security()])
    if dataset.warnings:
        raise ValueError(dataset.warnings)
    manifest = dataset.manifest(
        "wafscope-shop",
        VERSION,
        "WAFScope synthetic journeys and fixed policy controls",
        "NOASSERTION",
    )
    manifest["created_at"] = CREATED
    dataset.verify(manifest)
    directory.mkdir(parents=True, exist_ok=True)
    (directory / "default.jsonl").write_text(
        "".join(canonical(c.as_dict()) + "\n" for c in dataset.cases),
        encoding="utf-8",
        newline="\n",
    )
    (directory / "manifest.json").write_text(
        json.dumps(manifest, indent=2, sort_keys=True) + "\n",
        encoding="utf-8",
        newline="\n",
    )


if __name__ == "__main__":
    build(ROOT)

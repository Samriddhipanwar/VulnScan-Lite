
from bs4 import BeautifulSoup


def parse_html(html_content):
    soup = BeautifulSoup(html_content, "html.parser")

    # Extract website title
    title_tag = soup.find("title")
    title = title_tag.get_text(strip=True) if title_tag else None

    # Extract meta description
    description_tag = soup.find(
        "meta",
        attrs={"name": "description"}
    )

    description = (
        description_tag.get("content")
        if description_tag else None
    )

    # Look for possible CMS clues
    generator_tag = soup.find(
        "meta",
        attrs={"name": "generator"}
    )

    cms = generator_tag.get("content") if generator_tag else None

    return {
        "title": title,
        "description": description,
        "cms_hint": cms
    }

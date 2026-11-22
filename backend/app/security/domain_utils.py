import tldextract


def extract_domain(url: str) -> dict:
    """
    Extract subdomain, registered domain and public suffix.
    """
    extracted = tldextract.extract(url)

    return {
        "subdomain": extracted.subdomain,
        "domain": extracted.domain,
        "suffix": extracted.suffix,
        "registered_domain": extracted.top_domain_under_public_suffix,
    }
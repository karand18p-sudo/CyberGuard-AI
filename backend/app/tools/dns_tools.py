
import dns.resolver


def get_dns_records(domain: str) -> dict:
    """
    Retrieve A and MX records for a domain.
    """
    result = {
        "domain": domain,
        "a_records": [],
        "mx_records": [],
    }

    resolver = dns.resolver.Resolver()
    resolver.timeout = 3
    resolver.lifetime = 5

    # Retrieve A records (IPv4 addresses)
    try:
        answers = resolver.resolve(domain, "A")
        result["a_records"] = [
            answer.to_text() for answer in answers
        ]
    except (
        dns.resolver.NoAnswer,
        dns.resolver.NXDOMAIN,
        dns.resolver.NoNameservers,
        dns.exception.Timeout,
    ):
        pass

    # Retrieve MX records (mail servers)
    try:
        answers = resolver.resolve(domain, "MX")
        result["mx_records"] = [
            answer.to_text() for answer in answers
        ]
    except (
        dns.resolver.NoAnswer,
        dns.resolver.NXDOMAIN,
        dns.resolver.NoNameservers,
        dns.exception.Timeout,
    ):
        pass

    return result

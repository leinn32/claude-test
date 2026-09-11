"""Provider adapters. Every one is # STUB(v0): interface only, no network."""
from __future__ import annotations

from typing import Any, Protocol


class IntelAdapter(Protocol):
    provider: str

    def lookup(self, indicator_type: str, indicator: str) -> dict[str, Any]: ...


class VirusTotalAdapter:
    provider = "virustotal"

    def __init__(self, api_key: str):
        self.api_key = api_key

    def lookup(self, indicator_type: str, indicator: str) -> dict[str, Any]:
        # STUB(v0): GET https://www.virustotal.com/api/v3/files/{hash}
        raise NotImplementedError("STUB(v0): VirusTotalAdapter")


class ShodanAdapter:
    provider = "shodan"

    def __init__(self, api_key: str):
        self.api_key = api_key

    def lookup(self, indicator_type: str, indicator: str) -> dict[str, Any]:
        # STUB(v0): GET https://api.shodan.io/shodan/host/{ip}
        raise NotImplementedError("STUB(v0): ShodanAdapter")


class NvdAdapter:
    provider = "nvd"

    def __init__(self, api_key: str | None):
        self.api_key = api_key

    def lookup(self, indicator_type: str, indicator: str) -> dict[str, Any]:
        # STUB(v0): GET https://services.nvd.nist.gov/rest/json/cves/2.0?cveId=
        raise NotImplementedError("STUB(v0): NvdAdapter")


class MispAdapter:
    provider = "misp"

    def __init__(self, url: str, api_key: str):
        self.url, self.api_key = url, api_key

    def lookup(self, indicator_type: str, indicator: str) -> dict[str, Any]:
        # STUB(v0): POST {url}/attributes/restSearch  (OpenCTI would use GraphQL; adapter shape identical)
        raise NotImplementedError("STUB(v0): MispAdapter")

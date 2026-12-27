"""Demo status checker for the evaluation. It is never run."""

import requests
from elasticsearch7 import Elasticsearch

session = requests.Session()


def fetch_status(url: str) -> int:
    return session.get(url, timeout=5).status_code


def record(url: str) -> None:
    es = Elasticsearch(["http://localhost:9200"])
    es.index(index="status", body={"url": url, "code": fetch_status(url)})

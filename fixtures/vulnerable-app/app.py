"""Fixture sengaja rentan. Jangan dijalankan dan jangan di-deploy."""

import yaml


def load_untrusted(document: str) -> object:
    # Loader penuh mengeksekusi konstruktor YAML. Ini pola CVE-2020-14343.
    return yaml.load(document, Loader=yaml.Loader)

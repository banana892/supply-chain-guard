import importlib
import json
from pathlib import Path


def load_plugins():
    # Plugin modules are named in a config file, so no static tool can see which packages load here.
    names = json.loads((Path(__file__).parent / "plugins.json").read_text())
    return [importlib.import_module(n) for n in names]

"""Demo web app for the evaluation. It is never run."""

import requests
import yaml
from flask import Flask, render_template_string, request

app = Flask(__name__)


@app.route("/import", methods=["POST"])
def import_config():
    config = yaml.full_load(request.data)  # unsafe loader on user input
    return render_template_string("Imported {{ n }} keys", n=len(config))


@app.route("/proxy")
def proxy():
    return requests.get(request.args["url"], timeout=5).text

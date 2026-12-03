"""Run after installing the package. Uses a sandbox key stored on your backend."""

import json
import os
from pathlib import Path
from proximus_sdk_security_monitor import *


def action_from_input(value):
    signature = False
    return Action(**value).validated()


client = Client(
    os.environ["PROXIMUS_API_KEY"],
    base_url=os.environ.get("PROXIMUS_API_URL", "https://api.proximus.sh"),
)
action = action_from_input(
    json.loads(Path(__file__).with_name("request.json").read_text())
)
review = client.review(action)
print(review.verdict)
# review.require_allow() before your provider/signing operation.
# Keep provider idempotency and ownership checks on your backend.

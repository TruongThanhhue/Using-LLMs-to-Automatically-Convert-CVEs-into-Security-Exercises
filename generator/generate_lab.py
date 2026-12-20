import json
import os
import sys

import anthropic
from jsonschema import validate

MODEL = os.getenv("LAB_MODEL", "claude-sonnet-5-5")
HERE = os.path.dirname(os.path.abspath(__file__))

with open(os.path.join(HERE, "schema.json"), encoding="utf-8") as f:
    SCHEMA = json.load(f)
with open(os.path.join(HERE, "prompt.txt"), encoding="utf-8") as f:
    PROMPT = f.read()


def generate(enriched_path: str, feedback: str = "") -> dict:
    with open(enriched_path, encoding="utf-8") as f:
        ctx = json.load(f)

    user = PROMPT + "\n\nDỮ LIỆU ĐẦU VÀO:\n" + json.dumps(ctx, ensure_ascii=False)
    if feedback:
        user += "\n\nLẦN TRƯỚC BỊ LỖI, hãy sửa theo log sau:\n" + feedback

    client = anthropic.Anthropic()
    msg = client.messages.create(
        model=MODEL,
        max_tokens=8000,
        messages=[{"role": "user", "content": user}],
    )
    text = "".join(b.text for b in msg.content if b.type == "text").strip()
    text = text.removeprefix("```json").removesuffix("```").strip()

    data = json.loads(text)
    validate(instance=data, schema=SCHEMA)
    usage = {"input_tokens": msg.usage.input_tokens, "output_tokens": msg.usage.output_tokens}
    return {"lab": data, "usage": usage}


if __name__ == "__main__":
    src = sys.argv[1]
    out = generate(src)
    name = os.path.splitext(os.path.basename(src))[0]
    path = os.path.join(HERE, "out", f"{name}.lab.json")
    with open(path, "w", encoding="utf-8") as f:
        json.dump(out, f, ensure_ascii=False, indent=2)
    print("ok:", path, out["usage"])

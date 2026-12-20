import json
import os
import time

from openai import OpenAI, APIStatusError, APIConnectionError


class InfraOverloadedError(Exception):
    """Lỗi hạ tầng (quá tải/mạng) sau khi đã hết số lần retry — không phải lỗi logic của bài lab."""
    pass


BASE_URL = "https://openrouter.ai/api/v1"

# Chỉ dùng một model duy nhất cho mọi việc, không còn bước review riêng.
GEN_MODEL = os.getenv("LAB_GEN_MODEL", "z-ai/glm-5.3:free")

API_KEY = os.getenv("OPENROUTER_API_KEY", "")

_client = None


def _client_lazy():
    global _client
    if _client is None:
        if not API_KEY:
            raise RuntimeError("Thiếu biến môi trường OPENROUTER_API_KEY")
        _client = OpenAI(base_url=BASE_URL, api_key=API_KEY)
    return _client


def _call(model, user_text, max_tokens=8000, max_retries=4):
    client = _client_lazy()
    last_err = None
    for i in range(max_retries):
        try:
            resp = client.chat.completions.create(
                model=model,
                max_tokens=max_tokens,
                messages=[{"role": "user", "content": user_text}],
            )
            break
        except (APIStatusError, APIConnectionError) as e:
            last_err = e
            status = getattr(e, "status_code", None)
            retriable = status in (429, 500, 502, 503, 524) or isinstance(e, APIConnectionError)
            if not retriable:
                raise
            if i == max_retries - 1:
                raise InfraOverloadedError(
                    f"Model '{model}' quá tải liên tục sau {max_retries} lần thử (mã {status})."
                ) from e
            wait = min(30, 5 * (i + 1))
            print(f"  [thử lại {i+1}/{max_retries}] model quá tải ({status}), đợi {wait}s...")
            time.sleep(wait)
    else:
        raise last_err

    text = (resp.choices[0].message.content or "").strip()
    text = text.removeprefix("```json").removesuffix("```").strip()
    real_model = getattr(resp, "model", model)
    usage = {
        "input_tokens": getattr(resp.usage, "prompt_tokens", 0),
        "output_tokens": getattr(resp.usage, "completion_tokens", 0),
        "model_requested": model,
        "model_resolved": real_model,
    }
    return text, usage


def generate(prompt_text, schema, context, feedback=""):
    from jsonschema import validate

    user = prompt_text + "\n\nDỮ LIỆU ĐẦU VÀO:\n" + json.dumps(context, ensure_ascii=False)
    if feedback:
        user += "\n\nLẦN TRƯỚC BỊ LỖI, hãy sửa theo log sau:\n" + feedback

    text, usage = _call(GEN_MODEL, user)
    data = json.loads(text)
    validate(instance=data, schema=schema)
    return {"lab": data, "usage": usage}

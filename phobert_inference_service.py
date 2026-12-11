"""Remote CPU inference service for ScamShield NEW_1307 V5 FP32.

The 580 MB checkpoint is loaded once from a mounted model directory.
The service keeps transcripts in memory only and requires a Bearer token.
"""
from __future__ import annotations

import hashlib
import hmac
import json
import math
import os
import threading
from pathlib import Path

import torch
from flask import Flask, jsonify, request
from transformers import AutoTokenizer
from dotenv import load_dotenv

# The inference process reads the same local .env template when deployed separately.
# Explicit environment variables always take precedence.
load_dotenv(dotenv_path=Path(__file__).resolve().with_name(".env"), override=False)

from phobert_runtime.labels import (
    CONVERSATION_LABELS,
    CONVERSATION_RISKS,
    MESSAGE_FLAGS,
    MESSAGE_INTENTS,
    SPEAKER_TO_ID,
    TARGET_ACTIONS,
)
from phobert_runtime.model import PhoBERTConversationMultiTask

MODEL_NAME = "NEW_1307_V5_FP32"
EXPECTED_CHECKPOINT_SHA256 = (
    "bbc6731648fdddcd571a8905d9c0f2c02daedd9bec7b43c9673854f850775b92"
)

MODEL_DIR = Path(os.environ.get("PHOBERT_MODEL_DIR", "data/phobert_new1307_v5")).expanduser()
SEGMENTER_DIR = Path(os.environ.get("PHOBERT_VNCORENLP_DIR", "data/VnCoreNLP")).expanduser()
API_KEY = os.environ.get("PHOBERT_API_KEY", "").strip()
HOST = os.environ.get("PHOBERT_HOST", "0.0.0.0")
PORT = int(os.environ.get("PHOBERT_PORT", "8765"))
THREADS = max(1, min(4, int(os.environ.get("PHOBERT_THREADS", "2"))))

app = Flask(__name__)
app.config["MAX_CONTENT_LENGTH"] = 64 * 1024
_runner = None
_runner_lock = threading.Lock()


def sha256_file(path: Path) -> str:
    digest = hashlib.sha256()
    with path.open("rb") as handle:
        for chunk in iter(lambda: handle.read(1024 * 1024), b""):
            digest.update(chunk)
    return digest.hexdigest()


def _gap_bucket(previous_seconds, current_seconds) -> int:
    if previous_seconds is None or current_seconds is None:
        return 0
    try:
        delta = max(0.0, float(current_seconds) - float(previous_seconds))
    except (TypeError, ValueError):
        return 0
    return min(15, int(math.log2(delta + 1.0)))


def _timestamp_seconds(value):
    if value is None:
        return None
    try:
        number = float(value)
    except (TypeError, ValueError):
        return None
    if not math.isfinite(number) or number <= 0:
        return None
    # Android/server timestamps are normally Unix milliseconds.
    return number / 1000.0 if number > 100_000_000_000 else number


class PhoBERTRunner:
    def __init__(self):
        self.model = None
        self.tokenizer = None
        self.segmenter = None
        self.config = None
        self.lock = threading.RLock()
        self.device = torch.device("cpu")

    def load(self):
        required = [
            MODEL_DIR / "best_model.pt",
            MODEL_DIR / "model_config.json",
            MODEL_DIR / "config.json",
            MODEL_DIR / "vocab.txt",
            MODEL_DIR / "bpe.codes",
        ]
        missing = [str(path) for path in required if not path.is_file()]
        if missing:
            raise FileNotFoundError("Thiếu tệp checkpoint/tokenizer: " + ", ".join(missing))

        actual_sha = sha256_file(MODEL_DIR / "best_model.pt")
        if actual_sha != EXPECTED_CHECKPOINT_SHA256:
            raise RuntimeError(
                "SHA-256 checkpoint không khớp NEW_1307 V5 FP32; "
                "từ chối nạp nhầm mô hình."
            )

        self.config = json.loads(
            (MODEL_DIR / "model_config.json").read_text(encoding="utf-8")
        )
        if self.config.get("flag_head_mode") != "contextual":
            raise RuntimeError("Checkpoint không phải kiến trúc contextual của NEW_1307 V5.")
        if self.config.get("best_epoch") != 6:
            raise RuntimeError("Checkpoint không khớp epoch tốt nhất đã xác minh (epoch 6).")

        torch.set_num_threads(THREADS)
        try:
            torch.set_num_interop_threads(1)
        except RuntimeError:
            pass
        torch.backends.mha.set_fastpath_enabled(False)

        self.tokenizer = AutoTokenizer.from_pretrained(
            str(MODEL_DIR), use_fast=False, local_files_only=True
        )
        if self.tokenizer.pad_token_id is None:
            raise RuntimeError("PhoBERT tokenizer không có pad_token_id.")

        try:
            import py_vncorenlp
        except ImportError as exc:
            raise RuntimeError("Thiếu py-vncorenlp; cài requirements-phobert.txt.") from exc

        jar_files = list(SEGMENTER_DIR.glob("VnCoreNLP*.jar"))
        if not jar_files or not (SEGMENTER_DIR / "models").is_dir():
            raise FileNotFoundError("Thư mục VnCoreNLP thiếu JAR hoặc models.")
        self.segmenter = py_vncorenlp.VnCoreNLP(
            annotators=["wseg"], save_dir=str(SEGMENTER_DIR)
        )

        self.model = PhoBERTConversationMultiTask(
            model_name=self.config["model_id"],
            max_messages=int(self.config["max_messages"]),
            pretrained=False,
            config_source=str(MODEL_DIR),
            dropout=float(self.config.get("dropout", 0.1)),
            context_layers=int(self.config.get("context_layers", 2)),
            context_heads=int(self.config.get("context_heads", 8)),
            flag_head_mode=self.config.get("flag_head_mode", "contextual"),
        )

        checkpoint = MODEL_DIR / "best_model.pt"
        try:
            state = torch.load(
                checkpoint, map_location="cpu", weights_only=True, mmap=True
            )
        except TypeError:
            state = torch.load(checkpoint, map_location="cpu", weights_only=True)

        try:
            self.model.load_state_dict(state, strict=True, assign=True)
        except TypeError:
            self.model.load_state_dict(state, strict=True)
        del state
        self.model.to(self.device)
        self.model.eval()

    def predict(self, messages):
        if not isinstance(messages, list) or not messages or len(messages) > 12:
            raise ValueError("Cần từ 1 đến 12 tin nhắn.")
        if self.model is None:
            raise RuntimeError("Mô hình PhoBERT chưa được nạp.")

        total_chars = 0
        token_rows = []
        speaker_ids = []
        gap_buckets = []
        previous_time = None

        for item in messages:
            if not isinstance(item, dict):
                raise ValueError("Tin nhắn không hợp lệ.")
            text = str(item.get("text", "")).strip()[:800]
            if not text:
                raise ValueError("Tin nhắn rỗng.")
            total_chars += len(text)
            if total_chars > 6000:
                raise ValueError("Hội thoại vượt 6.000 ký tự.")

            role = str(item.get("sender_role", "UNKNOWN")).upper()
            if role == "SELF":
                role = "USER"
            elif role == "OTHER":
                role = "CONTACT"
            elif role not in ("USER", "CONTACT", "UNKNOWN"):
                role = "UNKNOWN"
            speaker_ids.append(SPEAKER_TO_ID[role])

            timestamp = _timestamp_seconds(item.get("message_timestamp"))
            gap_buckets.append(_gap_bucket(previous_time, timestamp))
            previous_time = timestamp

            segmented = self.segmenter.word_segment(
                " ".join(text.replace("\r", " ").replace("\n", " ").split())
            )
            segmented_text = " ".join(str(part).strip() for part in segmented if str(part).strip())
            if not segmented_text:
                segmented_text = self.tokenizer.unk_token or "<unk>"
            encoded = self.tokenizer(
                segmented_text,
                add_special_tokens=True,
                truncation=True,
                max_length=int(self.config["max_length"]),
                padding=False,
            )
            ids = encoded["input_ids"]
            if len(ids) < 2:
                raise ValueError("Tin nhắn tạo ra ít hơn hai token.")
            token_rows.append(ids)

        message_count = len(token_rows)
        token_count = max(len(row) for row in token_rows)
        pad_id = int(self.tokenizer.pad_token_id)

        input_ids = torch.full((1, message_count, token_count), pad_id, dtype=torch.long)
        attention_mask = torch.zeros((1, message_count, token_count), dtype=torch.long)
        message_mask = torch.ones((1, message_count), dtype=torch.bool)
        speakers = torch.tensor([speaker_ids], dtype=torch.long)
        gaps = torch.tensor([gap_buckets], dtype=torch.long)

        for index, row in enumerate(token_rows):
            length = len(row)
            input_ids[0, index, :length] = torch.tensor(row, dtype=torch.long)
            attention_mask[0, index, :length] = 1

        with self.lock, torch.inference_mode():
            outputs = self.model(
                input_ids=input_ids,
                attention_mask=attention_mask,
                message_mask=message_mask,
                speaker_ids=speakers,
                gap_buckets=gaps,
            )

        def distribution(tensor, names):
            probabilities = torch.softmax(tensor, dim=-1)[0].cpu().tolist()
            best = max(range(len(probabilities)), key=probabilities.__getitem__)
            return {"value": names[best], "confidence": round(float(probabilities[best]), 6)}

        message_results = []
        for index in range(message_count):
            intent = distribution(outputs["intent_logits"][:, index, :], MESSAGE_INTENTS)
            action = distribution(outputs["action_logits"][:, index, :], TARGET_ACTIONS)
            flag_values = torch.sigmoid(outputs["flags_logits"][0, index]).cpu().tolist()
            message_results.append({
                "index": index + 1,
                "intent": intent["value"],
                "intent_confidence": intent["confidence"],
                "target_action": action["value"],
                "target_action_confidence": action["confidence"],
                "flags": {
                    name: round(float(flag_values[j]), 6)
                    for j, name in enumerate(MESSAGE_FLAGS)
                },
            })

        return {
            "model": MODEL_NAME,
            "conversation": {
                "label": distribution(outputs["conversation_label_logits"], CONVERSATION_LABELS),
                "risk": distribution(outputs["conversation_risk_logits"], CONVERSATION_RISKS),
            },
            "messages": message_results,
        }


def get_runner():
    global _runner
    with _runner_lock:
        if _runner is None:
            runner = PhoBERTRunner()
            runner.load()
            _runner = runner
        return _runner


@app.get("/health")
def health():
    return jsonify(
        ok=_runner is not None,
        model=MODEL_NAME,
        loaded=_runner is not None,
    ), (200 if _runner is not None else 503)


@app.post("/predict")
def predict():
    if len(API_KEY) < 32:
        return jsonify(error="Dịch vụ chưa cấu hình API key hợp lệ."), 503
    supplied = request.headers.get("Authorization", "")
    expected = "Bearer " + API_KEY
    if not hmac.compare_digest(supplied, expected):
        return jsonify(error="Unauthorized"), 401

    payload = request.get_json(silent=True)
    if not isinstance(payload, dict):
        return jsonify(error="JSON không hợp lệ."), 400
    try:
        result = get_runner().predict(payload.get("messages"))
        return jsonify(result)
    except (ValueError, FileNotFoundError) as exc:
        return jsonify(error=str(exc)), 400
    except Exception:
        # Do not return model paths, transcripts, secrets or stack traces.
        app.logger.exception("PhoBERT inference failed")
        return jsonify(error="PhoBERT inference failed."), 503


if __name__ == "__main__":
    if len(API_KEY) < 32:
        raise SystemExit("PHOBERT_API_KEY phải có ít nhất 32 ký tự ngẫu nhiên.")
    # Load once at process start; one worker keeps one JVM and one model instance.
    get_runner()
    app.run(host=HOST, port=PORT, debug=False, threaded=True)

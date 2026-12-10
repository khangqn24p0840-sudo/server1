"""Exact NEW_1307 V5 MessageLocal model architecture used during training."""

from __future__ import annotations

import torch
from torch import nn
from transformers import AutoConfig, AutoModel

from .labels import (
    CONVERSATION_LABELS,
    CONVERSATION_RISKS,
    MESSAGE_FLAGS,
    MESSAGE_INTENTS,
    TARGET_ACTIONS,
)


class PhoBERTConversationMultiTask(nn.Module):
    """Classify message intent/actions/flags and conversation label/risk."""

    def __init__(
        self,
        model_name: str,
        max_messages: int = 16,
        pretrained: bool = True,
        config_source: str | None = None,
        dropout: float = 0.1,
        context_layers: int = 2,
        context_heads: int = 8,
        flag_head_mode: str = "contextual",
    ):
        super().__init__()
        allowed_flag_head_modes = {"contextual", "local_blocks_verification"}
        if flag_head_mode not in allowed_flag_head_modes:
            raise ValueError(
                f"flag_head_mode must be one of {sorted(allowed_flag_head_modes)}, "
                f"got {flag_head_mode!r}."
            )
        self.flag_head_mode = flag_head_mode
        if pretrained:
            self.encoder = AutoModel.from_pretrained(model_name)
        else:
            encoder_config = AutoConfig.from_pretrained(config_source or model_name)
            self.encoder = AutoModel.from_config(encoder_config)

        hidden_size = int(self.encoder.config.hidden_size)
        if hidden_size % context_heads != 0:
            raise ValueError(
                f"Encoder hidden size {hidden_size} must be divisible by "
                f"context_heads={context_heads}."
            )

        self.max_messages = int(max_messages)
        self.speaker_embedding = nn.Embedding(3, 32)
        self.position_embedding = nn.Embedding(self.max_messages, 32)
        self.gap_embedding = nn.Embedding(16, 16)
        self.metadata_projection = nn.Sequential(
            nn.Linear(hidden_size + 32 + 32 + 16, hidden_size),
            nn.LayerNorm(hidden_size),
            nn.GELU(),
            nn.Dropout(dropout),
        )

        encoder_layer = nn.TransformerEncoderLayer(
            d_model=hidden_size,
            nhead=context_heads,
            dim_feedforward=hidden_size * 2,
            dropout=dropout,
            activation="gelu",
            batch_first=True,
            norm_first=True,
        )
        self.context_encoder = nn.TransformerEncoder(
            encoder_layer,
            num_layers=context_layers,
        )
        self.context_attention = nn.Linear(hidden_size, 1)
        self.dropout = nn.Dropout(dropout)

        self.intent_head = nn.Linear(hidden_size, len(MESSAGE_INTENTS))
        self.action_head = nn.Linear(hidden_size, len(TARGET_ACTIONS))
        self.flags_head = nn.Linear(hidden_size, len(MESSAGE_FLAGS))
        self.conversation_label_head = nn.Linear(
            hidden_size, len(CONVERSATION_LABELS)
        )
        self.conversation_risk_head = nn.Linear(
            hidden_size, len(CONVERSATION_RISKS)
        )

    def forward(
        self,
        input_ids: torch.Tensor,
        attention_mask: torch.Tensor,
        message_mask: torch.Tensor,
        speaker_ids: torch.Tensor,
        gap_buckets: torch.Tensor,
    ) -> dict[str, torch.Tensor]:
        batch_size, message_count, token_count = input_ids.shape
        if message_count > self.max_messages:
            raise ValueError(
                f"Batch has {message_count} messages but model max_messages "
                f"is {self.max_messages}."
            )

        flat_valid = message_mask.reshape(-1).nonzero(as_tuple=False).squeeze(1)
        flat_ids = input_ids.reshape(batch_size * message_count, token_count)
        flat_attention = attention_mask.reshape(
            batch_size * message_count, token_count
        )
        valid_ids = flat_ids.index_select(0, flat_valid)
        valid_attention = flat_attention.index_select(0, flat_valid)

        encoded = self.encoder(
            input_ids=valid_ids,
            attention_mask=valid_attention,
            return_dict=True,
        )
        message_vectors = encoded.last_hidden_state[:, 0, :]
        flat_vectors = message_vectors.new_zeros(
            (batch_size * message_count, message_vectors.shape[-1])
        ).index_copy(0, flat_valid, message_vectors)
        message_vectors = flat_vectors.reshape(
            batch_size, message_count, message_vectors.shape[-1]
        )

        local_message_vectors = message_vectors
        positions = torch.arange(message_count, device=input_ids.device)
        positions = positions.unsqueeze(0).expand(batch_size, -1)
        metadata = torch.cat(
            [
                message_vectors,
                self.speaker_embedding(speaker_ids),
                self.position_embedding(positions),
                self.gap_embedding(gap_buckets),
            ],
            dim=-1,
        )
        message_vectors = self.metadata_projection(metadata)
        contextual = self.context_encoder(
            message_vectors,
            src_key_padding_mask=~message_mask,
        )

        attention_scores = self.context_attention(contextual).squeeze(-1)
        attention_scores = attention_scores.masked_fill(
            ~message_mask, torch.finfo(attention_scores.dtype).min
        )
        attention_weights = torch.softmax(attention_scores, dim=-1)
        conversation_vector = torch.sum(
            contextual * attention_weights.unsqueeze(-1), dim=1
        )

        contextual = self.dropout(contextual)
        conversation_vector = self.dropout(conversation_vector)

        flags_logits = self.flags_head(contextual)
        if self.flag_head_mode == "local_blocks_verification":
            flag_index = MESSAGE_FLAGS.index("blocks_verification")
            local_logits = self.flags_head(self.dropout(local_message_vectors))
            local_block_logit = local_logits[..., flag_index : flag_index + 1]
            flags_logits = torch.cat(
                [
                    flags_logits[..., :flag_index],
                    local_block_logit,
                    flags_logits[..., flag_index + 1 :],
                ],
                dim=-1,
            )

        return {
            "intent_logits": self.intent_head(contextual),
            "action_logits": self.action_head(contextual),
            "flags_logits": flags_logits,
            "conversation_label_logits": self.conversation_label_head(
                conversation_vector
            ),
            "conversation_risk_logits": self.conversation_risk_head(
                conversation_vector
            ),
        }

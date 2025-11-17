# app/storage/transcript.py
"""Append-only transcript + TranscriptHash helpers."""

from dataclasses import dataclass, field
from typing import List

from app.common.utils import sha256_hex


@dataclass
class TranscriptEntry:
    seqno: int
    ts: int
    ct_b64: str
    sig_b64: str
    peer_fingerprint: str


@dataclass
class Transcript:
    entries: List[TranscriptEntry] = field(default_factory=list)

    def append(self, entry: TranscriptEntry):
        self.entries.append(entry)

    def to_log_string(self) -> str:
        """
        Canonical string representation:
        seqno|ts|ct_b64|sig_b64|peer_fingerprint per line.
        """
        lines = []
        for e in self.entries:
            line = f"{e.seqno}|{e.ts}|{e.ct_b64}|{e.sig_b64}|{e.peer_fingerprint}"
            lines.append(line)
        return "\n".join(lines)

    def transcript_hash_hex(self) -> str:
        return sha256_hex(self.to_log_string().encode("utf-8"))

"""Streaming SEIPD v2 (RFC 9580 §5.13) encode/decode with chunked buffering.

Wire format produced by :class:`SeipdEncoder` and consumed by
:class:`SeipdDecoder`::

    version(1) || nonce(12) || ciphertext(N) || tag(16)
"""

from __future__ import annotations

import os
from typing import Any, BinaryIO, Optional

from cryptography.exceptions import InvalidTag
from cryptography.hazmat.primitives.ciphers import Cipher, algorithms, modes

SEIPD_VERSION = 2
SEIPD_TAG_SIZE = 16
SEIPD_HEADER_SIZE = 13
MAX_CHUNK_SIZE = 65536
MAX_SEIPD_PAYLOAD = 100 * 1024 * 1024
MAX_AAD_SIZE = 2**16


class InvalidTagError(Exception):
    """Raised when GCM authentication tag verification fails."""


def _validate_key(key: bytes) -> None:
    if not isinstance(key, (bytes, bytearray, memoryview)):
        raise TypeError("key must be bytes")
    if len(key) != 32:
        raise ValueError(f"key: expected 32 bytes, got {len(key)}")


def _validate_chunk_size(size: int) -> None:
    if not isinstance(size, int) or isinstance(size, bool):
        raise TypeError("chunk_size must be an int")
    if size <= 0:
        raise ValueError(f"chunk_size: must be positive, got {size}")
    if size > MAX_CHUNK_SIZE:
        raise ValueError(f"chunk_size: must be <= {MAX_CHUNK_SIZE}, got {size}")


def _validate_plaintext_size(size: int) -> None:
    if size > MAX_SEIPD_PAYLOAD:
        raise ValueError(f"plaintext size: {size} > {MAX_SEIPD_PAYLOAD} bytes")


def _validate_aad(aad: bytes) -> None:
    if not isinstance(aad, (bytes, bytearray, memoryview)):
        raise TypeError("aad must be bytes")
    if len(aad) > MAX_AAD_SIZE:
        raise ValueError(
            f"aad length: {len(aad)} exceeds maximum {MAX_AAD_SIZE} bytes"
        )


def _validate_tag(tag: bytes) -> None:
    if len(tag) != SEIPD_TAG_SIZE:
        raise ValueError(f"tag: expected {SEIPD_TAG_SIZE} bytes, got {len(tag)}")


class SeipdEncoder:
    """SEIPD v2 encoder for streaming plaintext -> ciphertext."""

    def __init__(
        self,
        key: bytes,
        *,
        aad: bytes = b"",
        chunk_size: int = MAX_CHUNK_SIZE,
    ) -> None:
        _validate_key(key)
        _validate_chunk_size(chunk_size)
        _validate_aad(aad)
        self.key = bytes(key)
        self.aad = bytes(aad)
        self.chunk_size = chunk_size
        self._cipher: Any = None
        self._total = 0
        self._plaintext_buffer = b""
        self._ciphertext = b""
        self._sink: Optional[BinaryIO] = None
        self._finalized = False
        self._nonce: Optional[bytes] = None

    def set_sink(self, sink: BinaryIO) -> "SeipdEncoder":
        """Attach a binary sink for streaming output; returns self for chaining."""
        self._sink = sink
        return self

    def _ensure_cipher(self) -> None:
        if self._cipher is None:
            self._nonce = os.urandom(12)
            self._cipher = Cipher(
                algorithms.AES(self.key), modes.GCM(self._nonce)
            ).encryptor()
            self._cipher.authenticate_additional_data(self.aad)
            self._emit(bytes([SEIPD_VERSION]) + self._nonce)

    def _emit(self, data: bytes) -> None:
        if self._sink is not None:
            self._sink.write(data)
        else:
            self._ciphertext += data

    def update(self, data: bytes) -> None:
        """Feed plaintext into the encoder and flush every full chunk."""
        if self._finalized:
            raise ValueError("encoder already finalized")
        if not isinstance(data, (bytes, bytearray, memoryview)):
            raise TypeError("data must be bytes")

        self._total += len(data)
        _validate_plaintext_size(self._total)

        self._ensure_cipher()
        self._plaintext_buffer += bytes(data)
        while len(self._plaintext_buffer) >= self.chunk_size:
            chunk = self._plaintext_buffer[: self.chunk_size]
            self._plaintext_buffer = self._plaintext_buffer[self.chunk_size :]
            self._emit(self._cipher.update(chunk))

    def finalize(self) -> bytes:
        """Flush the tail and emit the GCM tag."""
        if self._finalized:
            raise ValueError("encoder already finalized")
        self._finalized = True
        self._ensure_cipher()

        if self._plaintext_buffer:
            self._emit(self._cipher.update(self._plaintext_buffer))
            self._plaintext_buffer = b""

        final_ct = self._cipher.finalize()
        tag = self._cipher.tag
        _validate_tag(tag)

        tail = final_ct + tag
        if self._sink is not None:
            self._sink.write(tail)
            self._cipher = None
            return tail

        out = self._ciphertext + tail
        self._ciphertext = b""
        self._cipher = None
        return out


class SeipdDecoder:
    """SEIPD v2 decoder for streaming ciphertext -> plaintext."""

    def __init__(
        self,
        key: bytes,
        *,
        aad: bytes = b"",
        chunk_size: int = MAX_CHUNK_SIZE,
    ) -> None:
        _validate_key(key)
        _validate_chunk_size(chunk_size)
        _validate_aad(aad)
        self.key = bytes(key)
        self.aad = bytes(aad)
        self.chunk_size = chunk_size
        self._cipher: Any = None
        self._ciphertext_buffer = b""
        self._plaintext = b""
        self._sink: Optional[BinaryIO] = None
        self._version_extracted = False
        self._finalized = False

    def set_sink(self, sink: BinaryIO) -> "SeipdDecoder":
        """Attach a binary sink for streaming plaintext; returns self for chaining."""
        self._sink = sink
        return self

    def _ensure_cipher_from_buffer(self) -> bool:
        if self._version_extracted:
            return True
        if not self._ciphertext_buffer:
            return False
        version = self._ciphertext_buffer[0]
        if version != SEIPD_VERSION:
            raise ValueError(f"SEIPD version: expected {SEIPD_VERSION}, got {version}")
        if len(self._ciphertext_buffer) < SEIPD_HEADER_SIZE:
            return False
        nonce = self._ciphertext_buffer[1:SEIPD_HEADER_SIZE]
        self._cipher = Cipher(algorithms.AES(self.key), modes.GCM(nonce)).decryptor()
        self._cipher.authenticate_additional_data(self.aad)
        self._ciphertext_buffer = self._ciphertext_buffer[SEIPD_HEADER_SIZE:]
        self._version_extracted = True
        return True

    def _emit(self, data: bytes) -> None:
        if self._sink is not None and data:
            self._sink.write(data)

    def update(self, data: bytes) -> None:
        """Feed SEIPD packet bytes into the decoder."""
        if self._finalized:
            raise ValueError("decoder already finalized")
        if not isinstance(data, (bytes, bytearray, memoryview)):
            raise TypeError("data must be bytes")

        self._ciphertext_buffer += bytes(data)
        if not self._ensure_cipher_from_buffer():
            return

        while len(self._ciphertext_buffer) >= self.chunk_size + SEIPD_TAG_SIZE:
            chunk = self._ciphertext_buffer[: self.chunk_size]
            self._ciphertext_buffer = self._ciphertext_buffer[self.chunk_size :]
            pt = self._cipher.update(chunk)
            self._plaintext += pt
            self._emit(pt)

    def finalize(self) -> bytes:
        """Verify the GCM tag and return the decoded plaintext."""
        if self._finalized:
            raise ValueError("decoder already finalized")
        self._finalized = True

        if not self._version_extracted:
            raise ValueError("insufficient data for SEIPD header")
        if len(self._ciphertext_buffer) < SEIPD_TAG_SIZE:
            raise ValueError(
                "truncated SEIPD stream: missing authentication tag "
                f"({len(self._ciphertext_buffer)} < {SEIPD_TAG_SIZE} bytes)"
            )

        remaining_ct = self._ciphertext_buffer[:-SEIPD_TAG_SIZE]
        tag = self._ciphertext_buffer[-SEIPD_TAG_SIZE:]
        self._ciphertext_buffer = b""

        if remaining_ct:
            pt = self._cipher.update(remaining_ct)
            self._plaintext += pt
            self._emit(pt)

        try:
            final_pt = self._cipher.finalize_with_tag(tag)
        except InvalidTag as exc:
            raise InvalidTagError("invalid SEIPD tag") from exc
        self._plaintext += final_pt
        self._emit(final_pt)

        pt = self._plaintext
        self._plaintext = b""
        self._cipher = None
        self._version_extracted = False
        return pt

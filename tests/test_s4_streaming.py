"""Tests for streaming SEIPD v2 encoder/decoder."""

from __future__ import annotations

import io
import os
import time

import pytest

from pqblocks_openpgp.streaming import (
    MAX_CHUNK_SIZE,
    MAX_SEIPD_PAYLOAD,
    InvalidTagError,
    SeipdDecoder,
    SeipdEncoder,
)


class CountingSink:
    """Simple counting sink that tracks the number of write calls."""

    def __init__(self) -> None:
        self.write_count = 0

    def write(self, data: bytes) -> int:
        self.write_count += 1
        return len(data)


@pytest.fixture
def valid_key() -> bytes:
    return os.urandom(32)


@pytest.fixture
def invalid_key() -> bytes:
    return b"x" * 31


def test_encoder_streaming_roundtrip(valid_key):
    payload = b"x" * (1024 * 1024)
    start_time = time.time()

    sink = io.BytesIO()
    encoder = SeipdEncoder(valid_key).set_sink(sink)
    encoder.update(payload)
    encoder.finalize()
    encode_time = time.time() - start_time

    decoder = SeipdDecoder(valid_key)
    decoder.update(sink.getvalue())
    decoded = decoder.finalize()
    assert decoded == payload

    total_time = time.time() - start_time
    assert total_time < 0.5, f"Streaming roundtrip took too long: {total_time:.3f}s"
    assert encode_time < 0.3, f"Encoding took too long: {encode_time:.3f}s"


def test_decoder_streaming_roundtrip(valid_key):
    payload = b"y" * (1500 * 1024)

    enc_sink = io.BytesIO()
    enc = SeipdEncoder(valid_key).set_sink(enc_sink)
    enc.update(payload)
    enc.finalize()
    stream = enc_sink.getvalue()

    dec_sink = io.BytesIO()
    dec = SeipdDecoder(valid_key).set_sink(dec_sink)

    mid = len(stream) // 2
    dec.update(stream[:mid])
    dec.update(stream[mid:])

    decoded = dec.finalize()
    assert decoded == payload
    assert dec_sink.getvalue() == payload


def test_oversized_plaintext_raises(valid_key):
    import pqblocks_openpgp.streaming as streaming_mod

    original_max = streaming_mod.MAX_SEIPD_PAYLOAD
    try:
        streaming_mod.MAX_SEIPD_PAYLOAD = 1024
        encoder = SeipdEncoder(valid_key)
        with pytest.raises(ValueError, match="plaintext size: .+ > .+ bytes"):
            encoder.update(b"x" * 2048)
    finally:
        streaming_mod.MAX_SEIPD_PAYLOAD = original_max


def test_oversized_chunk_size_raises(valid_key):
    with pytest.raises(ValueError, match="chunk_size: must be <= .+"):
        SeipdEncoder(valid_key, chunk_size=MAX_CHUNK_SIZE + 1)


def test_invalid_key_size_raises(invalid_key):
    with pytest.raises(ValueError, match="key: expected 32 bytes"):
        SeipdEncoder(invalid_key)


def test_invalid_plaintext_size_raises(valid_key):
    encoder = SeipdEncoder(valid_key)
    with pytest.raises(ValueError, match="plaintext size: .+ > .+ bytes"):
        encoder.update(b"x" * (MAX_SEIPD_PAYLOAD // 2 + 500))
        encoder.update(b"x" * (MAX_SEIPD_PAYLOAD // 2 + 500))
        encoder.finalize()


def test_encoder_sink_streaming_memory_bound(valid_key):
    sink = CountingSink()
    encoder = SeipdEncoder(valid_key, chunk_size=1024).set_sink(sink)
    encoder.update(b"a" * 1000)
    encoder.update(b"y" * 1000)
    encoder.finalize()
    assert sink.write_count > 1


def test_decoder_sink_streaming_memory_bound(valid_key):
    payload = os.urandom(2000)

    enc_sink = io.BytesIO()
    enc = SeipdEncoder(valid_key).set_sink(enc_sink)
    enc.update(payload)
    enc.finalize()
    stream = enc_sink.getvalue()

    sink = CountingSink()
    dec = SeipdDecoder(valid_key, chunk_size=1024).set_sink(sink)
    mid = len(stream) // 2
    dec.update(stream[:mid])
    dec.update(stream[mid:])
    decoded = dec.finalize()
    assert sink.write_count > 1
    assert decoded == payload


def test_encoder_invalid_aad(valid_key):
    with pytest.raises(ValueError, match="aad length: .+ exceeds maximum"):
        SeipdEncoder(valid_key, aad=b"a" * (2**16 + 1))


def test_decoder_invalid_aad(valid_key):
    with pytest.raises(ValueError, match="aad length: .+ exceeds maximum"):
        SeipdDecoder(valid_key, aad=b"a" * (2**16 + 1))


def test_invalid_tag_during_finalize(valid_key):
    enc_sink = io.BytesIO()
    enc = SeipdEncoder(valid_key).set_sink(enc_sink)
    enc.update(b"test data")
    enc.finalize()
    stream = enc_sink.getvalue()
    corrupted = stream[:-16] + b"\xff" * 16
    dec = SeipdDecoder(valid_key)
    dec.update(corrupted)
    with pytest.raises(InvalidTagError):
        dec.finalize()


def test_decoder_rejects_wrong_version(valid_key):
    enc_sink = io.BytesIO()
    enc = SeipdEncoder(valid_key).set_sink(enc_sink)
    enc.update(b"test")
    enc.finalize()
    stream = enc_sink.getvalue()
    wrong = b"\x01" + stream[1:]
    dec = SeipdDecoder(valid_key)
    with pytest.raises(ValueError, match="SEIPD version"):
        dec.update(wrong)


def test_finalize_twice_raises(valid_key):
    enc = SeipdEncoder(valid_key)
    enc.update(b"data")
    enc.finalize()
    with pytest.raises(ValueError, match="already finalized"):
        enc.finalize()


def test_update_rejects_non_bytes(valid_key):
    encoder = SeipdEncoder(valid_key)
    with pytest.raises(TypeError, match="data must be bytes"):
        encoder.update("not bytes")  # type: ignore[arg-type]

    decoder = SeipdDecoder(valid_key)
    with pytest.raises(TypeError, match="data must be bytes"):
        decoder.update(123)  # type: ignore[arg-type]


def test_encoder_streaming_3chunk_boundary(valid_key):
    chunk_size = 1024
    payload = b"d" * (3 * chunk_size)

    enc_sink = io.BytesIO()
    enc = SeipdEncoder(valid_key, chunk_size=chunk_size).set_sink(enc_sink)
    enc.update(payload)
    final = enc.finalize()
    assert len(final) > 0

    dec = SeipdDecoder(valid_key, chunk_size=chunk_size)
    dec.update(enc_sink.getvalue())
    decoded = dec.finalize()
    assert decoded == payload

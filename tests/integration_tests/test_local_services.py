import io
import os

import clamd
import ollama
import pytest

CLAMD_SOCKET = os.environ.get("CLAMD_SOCKET", "/opt/homebrew/var/run/clamav/clamd.sock")
OLLAMA_HOST = os.environ.get("OLLAMA_HOST", "http://127.0.0.1:11434")

# Standard EICAR antivirus test string, split so this source file does not itself trigger scanners.
EICAR = b"X5O!P%@AP[4\\PZX54(P^)7CC)7}$" + b"EICAR-STANDARD-ANTIVIRUS-TEST-FILE!$H+H*"


@pytest.mark.integration
def test_clamd_is_up_and_detects_eicar() -> None:
    client = clamd.ClamdUnixSocket(CLAMD_SOCKET)
    assert client.ping() == "PONG"
    status, signature = client.instream(io.BytesIO(EICAR))["stream"]
    assert status == "FOUND"
    assert "Eicar" in signature


@pytest.mark.integration
def test_clamd_passes_clean_content() -> None:
    client = clamd.ClamdUnixSocket(CLAMD_SOCKET)
    status, _ = client.instream(io.BytesIO(b"hello"))["stream"]
    assert status == "OK"


@pytest.mark.integration
def test_ollama_embeds_with_local_model() -> None:
    client = ollama.Client(host=OLLAMA_HOST)
    response = client.embed(model="nomic-embed-text", input="personal document store")
    assert len(response.embeddings) == 1
    assert len(response.embeddings[0]) > 0

"""Append-only transcript + TranscriptHash helpers."""
import os
import json
from datetime import datetime
from app.common.utils import sha256_hex, now_ms

# Transcript directory
TRANSCRIPT_DIR = "transcripts"


def _ensure_transcript_dir():
    """Ensure transcript directory exists."""
    if not os.path.exists(TRANSCRIPT_DIR):
        os.makedirs(TRANSCRIPT_DIR)


def append_message(session_id: str, direction: str, seqno: int, encrypted_msg: str, signature: str, sender: str = None):
    """
    Append message to session transcript.
    
    Args:
        session_id: Unique session identifier
        direction: "sent" or "received"
        seqno: Sequence number
        encrypted_msg: Base64-encoded ciphertext
        signature: Base64-encoded signature
        sender: Sender identifier (CN)
    """
    _ensure_transcript_dir()
    
    transcript_file = os.path.join(TRANSCRIPT_DIR, f"{session_id}.log")
    
    entry = {
        "timestamp": now_ms(),
        "direction": direction,
        "seqno": seqno,
        "encrypted_msg": encrypted_msg,
        "signature": signature,
        "sender": sender
    }
    
    # Append as JSON line
    with open(transcript_file, 'a', encoding='utf-8') as f:
        f.write(json.dumps(entry) + '\n')


def compute_transcript_hash(session_id: str) -> str:
    """
    Compute SHA-256 hash of entire transcript file.
    
    Args:
        session_id: Session identifier
        
    Returns:
        str: Hex-encoded SHA-256 hash
    """
    _ensure_transcript_dir()
    
    transcript_file = os.path.join(TRANSCRIPT_DIR, f"{session_id}.log")
    
    if not os.path.exists(transcript_file):
        # Empty transcript
        return sha256_hex(b'')
    
    # Read entire file and hash
    with open(transcript_file, 'rb') as f:
        content = f.read()
    
    return sha256_hex(content)


def export_transcript(session_id: str, output_path: str = None) -> str:
    """
    Export transcript to specified path or return content.
    
    Args:
        session_id: Session identifier
        output_path: Output file path (optional)
        
    Returns:
        str: Path to exported file or transcript content
    """
    _ensure_transcript_dir()
    
    transcript_file = os.path.join(TRANSCRIPT_DIR, f"{session_id}.log")
    
    if not os.path.exists(transcript_file):
        return None
    
    if output_path:
        # Copy to output path
        import shutil
        shutil.copy2(transcript_file, output_path)
        return output_path
    else:
        # Return content
        with open(transcript_file, 'r', encoding='utf-8') as f:
            return f.read()


def get_transcript_entries(session_id: str) -> list:
    """
    Get all entries from transcript as list of dicts.
    
    Args:
        session_id: Session identifier
        
    Returns:
        list: List of transcript entry dicts
    """
    _ensure_transcript_dir()
    
    transcript_file = os.path.join(TRANSCRIPT_DIR, f"{session_id}.log")
    
    if not os.path.exists(transcript_file):
        return []
    
    entries = []
    with open(transcript_file, 'r', encoding='utf-8') as f:
        for line in f:
            line = line.strip()
            if line:
                try:
                    entries.append(json.loads(line))
                except json.JSONDecodeError:
                    continue
    
    return entries


def create_session_id(client_cn: str, server_cn: str) -> str:
    """
    Create unique session ID from client and server CNs and timestamp.
    
    Args:
        client_cn: Client common name
        server_cn: Server common name
        
    Returns:
        str: Unique session ID
    """
    timestamp = datetime.now().strftime("%Y%m%d_%H%M%S")
    session_id = f"{client_cn}_{server_cn}_{timestamp}"
    return session_id


def clear_transcript(session_id: str):
    """
    Delete transcript file (for testing).
    
    Args:
        session_id: Session identifier
    """
    transcript_file = os.path.join(TRANSCRIPT_DIR, f"{session_id}.log")
    if os.path.exists(transcript_file):
        os.remove(transcript_file)


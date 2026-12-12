# capston.py
# Aplikasi khusus Shopee & CPAS Analytics Utilities + Visualisasi, AI Daily Advisor & Akun Terenkripsi

import base64
import hashlib
import hmac
import io
import json
import os
import re
import sqlite3
import zlib
from datetime import datetime
from io import BytesIO
from typing import Any, Optional

import altair as alt
import pandas as pd
import requests
import streamlit as st
from openpyxl import load_workbook
from openpyxl.styles import Alignment, Font, PatternFill
from openpyxl.utils import get_column_letter
from openpyxl.worksheet.datavalidation import DataValidation

try:
    from cryptography.fernet import Fernet, InvalidToken
    HAS_CRYPTOGRAPHY = True
except ImportError:
    HAS_CRYPTOGRAPHY = False
    InvalidToken = ValueError

# Konfigurasi halaman utama
st.set_page_config(
    page_title="Shopee & CPAS — Analytics & AI Advisor",
    page_icon="🟠",
    layout="wide",
)

DB_PATH = os.getenv("SHOPEE_APP_DB_PATH", "shopee_app_secure.db")
PBKDF2_ITERATIONS = 200_000


# ==========================================
# SECURITY, AUTH & ENCRYPTED STORAGE (SQLITE)
# ==========================================
def get_server_pepper() -> bytes:
    """Pepper opsional dari st.secrets/env server untuk memperkuat derivasi kunci."""
    try:
        if "APP_SECRET_PEPPER" in st.secrets:
            val = str(st.secrets["APP_SECRET_PEPPER"]).strip()
            if val:
                return val.encode("utf-8")
    except Exception:
        pass
    return os.getenv("APP_SECRET_PEPPER", "").strip().encode("utf-8")


def init_db(db_path: str = DB_PATH) -> None:
    """Inisialisasi tabel SQLite untuk user, pengaturan terenkripsi, dan riwayat terenkripsi."""
    with sqlite3.connect(db_path) as conn:
        conn.execute(
            """
            CREATE TABLE IF NOT EXISTS users (
                id INTEGER PRIMARY KEY AUTOINCREMENT,
                username TEXT UNIQUE NOT NULL,
                pw_salt BLOB NOT NULL,
                pw_hash BLOB NOT NULL,
                enc_salt BLOB NOT NULL,
                created_at TEXT NOT NULL
            )
            """
        )
        conn.execute(
            """
            CREATE TABLE IF NOT EXISTS user_settings (
                user_id INTEGER PRIMARY KEY,
                encrypted_settings BLOB NOT NULL,
                updated_at TEXT NOT NULL,
                FOREIGN KEY (user_id) REFERENCES users(id) ON DELETE CASCADE
            )
            """
        )
        conn.execute(
            """
            CREATE TABLE IF NOT EXISTS user_history (
                id INTEGER PRIMARY KEY AUTOINCREMENT,
                user_id INTEGER NOT NULL,
                module TEXT NOT NULL,
                label TEXT NOT NULL,
                encrypted_payload BLOB NOT NULL,
                created_at TEXT NOT NULL,
                FOREIGN KEY (user_id) REFERENCES users(id) ON DELETE CASCADE
            )
            """
        )
        conn.execute(
            "CREATE INDEX IF NOT EXISTS idx_history_user_mod ON user_history (user_id, module, id DESC)"
        )
        conn.commit()


def _derive_pw_hash(password: str, salt: bytes) -> bytes:
    return hashlib.pbkdf2_hmac(
        "sha256",
        password.encode("utf-8") + get_server_pepper(),
        salt,
        PBKDF2_ITERATIONS,
    )


def _derive_enc_key(password: str, enc_salt: bytes) -> bytes:
    """Turunkan kunci enkripsi 32-byte khusus per user dari password + salt unik."""
    return hashlib.pbkdf2_hmac(
        "sha256",
        password.encode("utf-8") + get_server_pepper(),
        enc_salt,
        PBKDF2_ITERATIONS,
        dklen=32,
    )


def _xor_keystream(key: bytes, nonce: bytes, length: int) -> bytes:
    """Keystream deterministik berbasis SHA-256 CTR (fallback bila cryptography tidak terpasang)."""
    out = bytearray()
    counter = 0
    while len(out) < length:
        block = hashlib.sha256(key + nonce + counter.to_bytes(4, "big")).digest()
        out.extend(block)
        counter += 1
    return bytes(out[:length])


def encrypt_bytes(raw_bytes: bytes, raw_key: bytes) -> bytes:
    """Kompres + enkripsi terautentikasi (Fernet AES-CBC+HMAC, atau fallback Encrypt-then-MAC)."""
    compressed = zlib.compress(raw_bytes, level=6)
    if HAS_CRYPTOGRAPHY:
        fernet_key = base64.urlsafe_b64encode(raw_key)
        token = Fernet(fernet_key).encrypt(compressed)
        return b"FRN1" + token

    nonce = os.urandom(16)
    enc_k = hashlib.sha256(raw_key + b":enc").digest()
    mac_k = hashlib.sha256(raw_key + b":mac").digest()
    stream = _xor_keystream(enc_k, nonce, len(compressed))
    ciphertext = bytes(a ^ b for a, b in zip(compressed, stream))
    tag = hmac.new(mac_k, b"STD1" + nonce + ciphertext, hashlib.sha256).digest()
    return b"STD1" + nonce + tag + ciphertext


def decrypt_bytes(blob: bytes, raw_key: bytes) -> bytes:
    """Dekripsi + verifikasi integritas data terenkripsi."""
    if not blob or len(blob) < 4:
        raise ValueError("Data terenkripsi tidak valid.")
    prefix = blob[:4]
    body = blob[4:]

    if prefix == b"FRN1":
        if not HAS_CRYPTOGRAPHY:
            raise RuntimeError("Library 'cryptography' diperlukan untuk membaca data ini.")
        fernet_key = base64.urlsafe_b64encode(raw_key)
        compressed = Fernet(fernet_key).decrypt(body)
        return zlib.decompress(compressed)

    if prefix == b"STD1":
        if len(body) < 48:
            raise ValueError("Format ciphertext rusak.")
        nonce = body[:16]
        tag = body[16:48]
        ciphertext = body[48:]
        enc_k = hashlib.sha256(raw_key + b":enc").digest()
        mac_k = hashlib.sha256(raw_key + b":mac").digest()
        expected_tag = hmac.new(mac_k, b"STD1" + nonce + ciphertext, hashlib.sha256).digest()
        if not hmac.compare_digest(tag, expected_tag):
            raise ValueError("Verifikasi integritas/kunci gagal.")
        stream = _xor_keystream(enc_k, nonce, len(ciphertext))
        compressed = bytes(a ^ b for a, b in zip(ciphertext, stream))
        return zlib.decompress(compressed)

    raise ValueError("Skema enkripsi tidak dikenali.")


def _encode_for_json(obj: Any) -> Any:
    """Konversi aman struktur data (termasuk bytes & DataFrame) ke JSON tanpa pickle."""
    if isinstance(obj, bytes):
        return {"__type__": "bytes", "b64": base64.b64encode(obj).decode("ascii")}
    if isinstance(obj, pd.DataFrame):
        return {
            "__type__": "dataframe",
            "columns": list(obj.columns),
            "records": obj.to_dict(orient="records"),
        }
    if isinstance(obj, dict):
        return {str(k): _encode_for_json(v) for k, v in obj.items()}
    if isinstance(obj, list):
        return [_encode_for_json(v) for v in obj]
    if isinstance(obj, (int, float, str, bool)) or obj is None:
        if isinstance(obj, float) and pd.isna(obj):
            return None
        return obj
    return str(obj)


def _decode_from_json(obj: Any) -> Any:
    if isinstance(obj, dict):
        t = obj.get("__type__")
        if t == "bytes":
            return base64.b64decode(obj["b64"].encode("ascii"))
        if t == "dataframe":
            return pd.DataFrame(obj.get("records", []), columns=obj.get("columns", []))
        return {k: _decode_from_json(v) for k, v in obj.items()}
    if isinstance(obj, list):
        return [_decode_from_json(v) for v in obj]
    return obj


def encrypt_object(obj: Any, raw_key: bytes) -> bytes:
    raw_json = json.dumps(_encode_for_json(obj), ensure_ascii=False).encode("utf-8")
    return encrypt_bytes(raw_json, raw_key)


def decrypt_object(blob: bytes, raw_key: bytes) -> Any:
    raw_json = decrypt_bytes(blob, raw_key)
    return _decode_from_json(json.loads(raw_json.decode("utf-8")))


def register_user(username: str, password: str, db_path: str = DB_PATH) -> tuple[bool, str]:
    uname = username.strip().lower()
    if not re.fullmatch(r"[a-z0-9_.-]{3,32}", uname):
        return False, "Username harus 3–32 karakter (huruf, angka, titik, strip, atau garis bawah)."
    if len(password) < 6:
        return False, "Password minimal 6 karakter."

    pw_salt = os.urandom(16)
    enc_salt = os.urandom(16)
    pw_hash = _derive_pw_hash(password, pw_salt)
    now = datetime.now().strftime("%Y-%m-%d %H:%M:%S")

    try:
        with sqlite3.connect(db_path) as conn:
            conn.execute(
                "INSERT INTO users (username, pw_salt, pw_hash, enc_salt, created_at) VALUES (?, ?, ?, ?, ?)",
                (uname, pw_salt, pw_hash, enc_salt, now),
            )
            conn.commit()
        return True, "Registrasi berhasil! Silakan login."
    except sqlite3.IntegrityError:
        return False, "Username sudah terdaftar. Silakan pilih username lain."


def authenticate_user(username: str, password: str, db_path: str = DB_PATH) -> Optional[dict]:
    uname = username.strip().lower()
    with sqlite3.connect(db_path) as conn:
        row = conn.execute(
            "SELECT id, username, pw_salt, pw_hash, enc_salt FROM users WHERE username = ?",
            (uname,),
        ).fetchone()
    if not row:
        return None
    user_id, db_username, pw_salt, pw_hash, enc_salt = row
    candidate = _derive_pw_hash(password, pw_salt)
    if not hmac.compare_digest(candidate, pw_hash):
        return None
    enc_key = _derive_enc_key(password, enc_salt)
    return {"id": user_id, "username": db_username, "enc_key": enc_key}


def save_user_settings(user: dict, settings: dict, db_path: str = DB_PATH) -> None:
    enc_blob = encrypt_object(settings, user["enc_key"])
    now = datetime.now().strftime("%Y-%m-%d %H:%M:%S")
    with sqlite3.connect(db_path) as conn:
        conn.execute(
            """
            INSERT INTO user_settings (user_id, encrypted_settings, updated_at)
            VALUES (?, ?, ?)
            ON CONFLICT(user_id) DO UPDATE SET
                encrypted_settings = excluded.encrypted_settings,
                updated_at = excluded.updated_at
            """,
            (user["id"], enc_blob, now),
        )
        conn.commit()


def load_user_settings(user: dict, db_path: str = DB_PATH) -> dict:
    with sqlite3.connect(db_path) as conn:
        row = conn.execute(
            "SELECT encrypted_settings FROM user_settings WHERE user_id = ?",
            (user["id"],),
        ).fetchone()
    if not row:
        return {}
    try:
        return decrypt_object(row[0], user["enc_key"])
    except Exception:
        return {}


def save_history_entry(
    user: dict, module: str, label: str, payload: Any, db_path: str = DB_PATH, max_per_module: int = 15
) -> int:
    """Simpan snapshot hasil proses/AI user secara terenkripsi ke database."""
    enc_blob = encrypt_object(payload, user["enc_key"])
    now = datetime.now().strftime("%Y-%m-%d %H:%M:%S")
    with sqlite3.connect(db_path) as conn:
        cur = conn.execute(
            """
            INSERT INTO user_history (user_id, module, label, encrypted_payload, created_at)
            VALUES (?, ?, ?, ?, ?)
            """,
            (user["id"], module, label[:120], enc_blob, now),
        )
        entry_id = cur.lastrowid
        # Jaga agar riwayat per modul tetap ringkas (otomatis hapus yang terlalu lama)
        conn.execute(
            """
            DELETE FROM user_history
            WHERE user_id = ? AND module = ? AND id NOT IN (
                SELECT id FROM user_history
                WHERE user_id = ? AND module = ?
                ORDER BY id DESC LIMIT ?
            )
            """,
            (user["id"], module, user["id"], module, max_per_module),
        )
        conn.commit()
    return entry_id


def list_user_history(user: dict, limit: int = 30, db_path: str = DB_PATH) -> list[dict]:
    with sqlite3.connect(db_path) as conn:
        rows = conn.execute(
            """
            SELECT id, module, label, created_at
            FROM user_history
            WHERE user_id = ?
            ORDER BY id DESC
            LIMIT ?
            """,
            (user["id"], limit),
        ).fetchall()
    return [
        {"id": r[0], "module": r[1], "label": r[2], "created_at": r[3]}
        for r in rows
    ]


def load_history_entry(user: dict, entry_id: int, db_path: str = DB_PATH) -> Optional[tuple[str, Any]]:
    with sqlite3.connect(db_path) as conn:
        row = conn.execute(
            "SELECT module, encrypted_payload FROM user_history WHERE id = ? AND user_id = ?",
            (entry_id, user["id"]),
        ).fetchone()
    if not row:
        return None
    module, enc_blob = row
    return module, decrypt_object(enc_blob, user["enc_key"])


def delete_history_entry(user: dict, entry_id: int, db_path: str = DB_PATH) -> None:
    with sqlite3.connect(db_path) as conn:
        conn.execute(
            "DELETE FROM user_history WHERE id = ? AND user_id = ?",
            (entry_id, user["id"]),
        )
        conn.commit()


def restore_latest_user_workspace(user: dict, db_path: str = DB_PATH) -> int:
    """Pulihkan otomatis hasil terakhir tiap modul & pengaturan user saat login."""
    restored_count = 0
    settings = load_user_settings(user, db_path=db_path)
    st.session_state["saved_user_settings"] = settings

    module_to_state = {
        "shopee_ads": "ads_result",
        "analitik_produk": "analitik_result",
        "shopee_out": "out_result",
        "ai_ads": "ai_advice_ads",
        "ai_analitik": "ai_advice_analitik",
        "ai_out": "ai_advice_out",
        "ai_combined": "ai_advice_combined",
    }

    with sqlite3.connect(db_path) as conn:
        for mod, state_key in module_to_state.items():
            row = conn.execute(
                """
                SELECT encrypted_payload FROM user_history
                WHERE user_id = ? AND module = ?
                ORDER BY id DESC LIMIT 1
                """,
                (user["id"], mod),
            ).fetchone()
            if row:
                try:
                    st.session_state[state_key] = decrypt_object(row[0], user["enc_key"])
                    restored_count += 1
                except Exception:
                    pass
    return restored_count


# ==========================================
# HELPER FUNCTIONS (API KEY, DATA & EXCEL)
# ==========================================
def get_server_api_key() -> str:
    """Ambil API key dari st.secrets atau environment server tanpa pernah dikirim ke browser."""
    try:
        if "GEMINI_API_KEY" in st.secrets:
            val = st.secrets["GEMINI_API_KEY"]
            if val:
                return str(val).strip()
    except Exception:
        pass
    return os.getenv("GEMINI_API_KEY", "").strip()


def read_uploaded_bytes(uploaded_file) -> Optional[bytes]:
    if uploaded_file is None:
        return None
    try:
        uploaded_file.seek(0)
    except Exception:
        pass
    return uploaded_file.read()


def parse_indonesian_number(x) -> float:
    """
    Parse angka fleksibel untuk format Indonesia ('1.250.000', '150.000', '12,33', '1.250.000,50', 'Rp 45.000')
    maupun format internasional ('1,250,000.50', '12.33', '0.125').
    """
    if x is None or (isinstance(x, float) and pd.isna(x)):
        return float("nan")
    if isinstance(x, (int, float)):
        return float(x)

    s = str(x).strip()
    if not s or s in {"-", "--", "N/A", "n/a", "nan", "NaN", "None"}:
        return float("nan")

    s = re.sub(r"(?i)\b(?:rp|idr)\b", "", s)
    s = s.replace("Rp", "").replace("rp", "").replace("%", "").replace("\u00a0", "").replace(" ", "").strip()
    if not s or s == "-":
        return float("nan")

    has_dot = "." in s
    has_comma = "," in s

    if has_dot and has_comma:
        if s.rfind(",") > s.rfind("."):
            s = s.replace(".", "").replace(",", ".")
        else:
            s = s.replace(",", "")
    elif has_comma:
        if re.fullmatch(r"[+-]?[1-9]\d{0,2}(?:,\d{3})+", s):
            s = s.replace(",", "")
        else:
            s = s.replace(",", ".")
    elif has_dot:
        if re.fullmatch(r"[+-]?[1-9]\d{0,2}(?:\.\d{3})+", s):
            s = s.replace(".", "")

    try:
        return float(s)
    except ValueError:
        return float("nan")


def to_excel_bytes_from_sheets(sheets: dict) -> bytes:
    output = BytesIO()
    with pd.ExcelWriter(output, engine="openpyxl") as writer:
        for sheet_name, df in sheets.items():
            df.to_excel(writer, sheet_name=sheet_name, index=False)

            if "Ringkasan" in sheet_name:
                try:
                    ws = writer.sheets[sheet_name]
                    for col_idx in range(1, len(df.columns) + 1):
                        col_letter = get_column_letter(col_idx)
                        ws.column_dimensions[col_letter].width = 40
                        cell = ws.cell(row=2, column=col_idx)
                        cell.alignment = Alignment(wrap_text=True, vertical="top")
                except Exception:
                    pass

    output.seek(0)
    return output.getvalue()


_DOT_COMMA_TABLE = str.maketrans(".,", ",.")


def swap_dot_comma_df(df: pd.DataFrame) -> pd.DataFrame:
    def swap_cell(x):
        if isinstance(x, str):
            return x.translate(_DOT_COMMA_TABLE)
        return x

    if hasattr(df, "map"):
        return df.map(swap_cell)
    return df.applymap(swap_cell)


@st.cache_data
def load_uploaded_csv_bytes(file_bytes: bytes) -> pd.DataFrame:
    if file_bytes is None:
        raise ValueError("No file bytes provided")
    raw = file_bytes.decode("utf-8-sig", errors="ignore")
    lines = raw.splitlines()

    header_keys = ["Nama Iklan", "Nama Iklan/Produk"]
    header_idx = None
    for i, line in enumerate(lines[:30]):
        if any(k in line for k in header_keys):
            header_idx = i
            break
    if header_idx is None:
        raise ValueError("Header Nama Iklan tidak ditemukan")

    delimiter = ";" if lines[header_idx].count(";") > lines[header_idx].count(",") else ","
    clean_csv = "\n".join(lines[header_idx:])
    df = pd.read_csv(io.StringIO(clean_csv), sep=delimiter, engine="python", on_bad_lines="skip")
    df.columns = df.columns.str.replace("\ufeff", "", regex=False).str.strip()
    return df


def normalize_nama_iklan_column(df: pd.DataFrame) -> pd.DataFrame:
    for col in ["Nama Iklan", "Nama Iklan/Produk"]:
        if col in df.columns:
            return df.rename(columns={col: "Nama Iklan"})
    raise ValueError("Kolom Nama Iklan tidak ditemukan")


def short_nama_iklan(nama, max_words=2):
    if pd.isna(nama):
        return nama
    text = str(nama).strip()
    if text.lower().startswith("grup"):
        return text.split(" - ")[0]
    text = re.sub(r"\[.*?\]", "", text).strip()

    feature_blacklist = {
        "promo", "diskon", "broad", "testing", "sale", "couple", "bundle", "paket",
        "hitam", "black", "putih", "white", "navy", "biru", "blue", "merah", "red",
        "hijau", "green", "coklat", "brown", "abu", "grey", "gray", "cream", "beige",
        "maroon", "ungu", "purple", "tosca", "olive", "sage", "pink", "ukuran", "size",
    }
    store_blacklist = {
        "official", "shop", "store", "boutique", "fashion", "my", "by", "original", "premium", "id"
    }
    context_blacklist = {
        "terbaru", "new", "update", "launch", "launching", "viral", "hits",
        "best", "seller", "bestseller", "trend", "trending", "populer",
        "2024", "2025", "2026", "2027", "2028", "2029", "2030",
    }
    all_blacklists = feature_blacklist | store_blacklist | context_blacklist
    product_keywords = {
        "dress", "set", "reject", "lebaran", "tunik", "abaya",
        "blouse", "khimar", "rok", "pashmina", "hijab", "outer",
    }

    parts = re.split(r"\s*[-|,/]\s*", text)
    candidates = []
    for part in parts:
        words = part.split()
        valid_words = []
        for w in words:
            wl_clean = re.sub(r"[^a-z0-9]", "", w.lower())
            if wl_clean in all_blacklists or not wl_clean:
                continue
            valid_words.append(w)
        if valid_words:
            candidates.append(valid_words)

    best_candidate = []
    for cand in candidates:
        if len(cand) >= 2 and any(re.sub(r"[^a-z0-9]", "", w.lower()) in product_keywords for w in cand):
            best_candidate = cand

    if not best_candidate:
        for cand in candidates:
            if any(re.sub(r"[^a-z0-9]", "", w.lower()) in product_keywords for w in cand):
                best_candidate = cand
                break
    if not best_candidate:
        for cand in candidates:
            if len(cand) >= 2:
                best_candidate = cand
                break
    if not best_candidate and candidates:
        best_candidate = candidates[0]
    if not best_candidate:
        best_candidate = text.split()

    if len(best_candidate) > max_words:
        kw_idx = -1
        for i, w in enumerate(best_candidate):
            if re.sub(r"[^a-z0-9]", "", w.lower()) in product_keywords:
                kw_idx = i
                break
        if kw_idx != -1:
            start_idx = max(0, kw_idx - max_words + 1)
            if start_idx + max_words > len(best_candidate):
                start_idx = max(0, len(best_candidate) - max_words)
            best_candidate = best_candidate[start_idx : start_idx + max_words]
        else:
            best_candidate = best_candidate[:max_words]

    return " ".join(best_candidate).title()


def highlight_row(row, roas_min=8.0, roas_target=10.0, min_cost=10000):
    styles = [""] * len(row)
    roas = row.get("Efektifitas Iklan")
    sales = row.get("Produk Terjual")
    gmv = row.get("Penjualan Langsung (GMV Langsung)")
    cost = row.get("Biaya")

    if pd.isna(sales) or pd.isna(cost):
        return styles
    if (cost == 0) and (sales > 0):
        return ["color: #006400"] * len(row)
    if sales == 0 and cost >= min_cost:
        return ["color: #FF0000"] * len(row)
    if sales == 0 and cost < min_cost:
        return styles

    if pd.notna(roas):
        try:
            if roas < roas_min:
                styles = ["background-color: #ffc7ce"] * len(row)
            elif roas < roas_target:
                styles = ["background-color: #ffeb9c"] * len(row)
            else:
                styles = ["background-color: #c6efce"] * len(row)
        except Exception:
            pass

    try:
        nama_idx = row.index.get_loc("Nama Iklan")
    except Exception:
        nama_idx = None
    try:
        gmv_idx = row.index.get_loc("Penjualan Langsung (GMV Langsung)")
    except Exception:
        gmv_idx = None

    if sales > 0 and (pd.isna(gmv) or gmv == 0):
        if nama_idx is not None:
            styles[nama_idx] = "background-color: #bde2f5"
        if gmv_idx is not None:
            styles[gmv_idx] = "background-color: #bde2f5"
    return styles


def get_iklan_color(row, csv_mode, roas_min=8.0, roas_target=10.0, min_cost=10000):
    roas = row.get("Efektifitas Iklan")
    sales = row.get("Produk Terjual")
    cost = row.get("Biaya")

    if pd.isna(sales) or pd.isna(cost):
        return None
    if (cost == 0) and (sales > 0):
        return None
    if sales == 0 and cost >= min_cost:
        return None
    if sales == 0 and cost < min_cost:
        return None

    if csv_mode == "CSV Grup Iklan (hanya iklan produk)":
        if pd.isna(roas):
            return "HIJAU" if sales > 0 else None

    if pd.isna(roas) or roas < roas_min:
        return "MERAH"
    elif roas < roas_target:
        return "KUNING"
    else:
        return "HIJAU"


def normalize_cols(df):
    return df.rename(columns=lambda c: re.sub(r"\s+", " ", str(c).replace("\ufeff", "").strip()))


def drop_kode_variasi_cols(df):
    cols_to_drop = [c for c in df.columns if c.strip().lower() == "kode variasi"]
    return df.drop(columns=cols_to_drop, errors="ignore")


def extract_variation_base(name):
    if pd.isna(name):
        return ""
    s = str(name).strip()
    if s == "" or s == "-":
        return ""
    if "," in s:
        parts = s.rsplit(",", 1)
        base = parts[0].strip()
    else:
        base = s
    return base


def clean_idr_number(x):
    val = parse_indonesian_number(x)
    return 0.0 if pd.isna(val) else val


def safe_div(a, b):
    try:
        a, b = float(a), float(b)
        return 0.0 if b == 0 else a / b
    except Exception:
        return 0.0


def format_percentage(val):
    return f"{val * 100:.2f}%".replace(".", ",")


def format_rupiah(val: float) -> str:
    try:
        return f"Rp {val:,.0f}".replace(",", ".")
    except Exception:
        return "Rp 0"


def to_excel_bytes_with_styling(df, product_merge_col="Kode Produk", highlight_condition=None):
    buf = io.BytesIO()
    df.to_excel(buf, index=False, sheet_name="Sheet1")
    buf.seek(0)
    wb = load_workbook(buf)
    ws = wb.active

    header = [cell.value for cell in next(ws.iter_rows(min_row=1, max_row=1))]
    prod_col_idx = header.index(product_merge_col) + 1 if product_merge_col in header else None

    idr_col_indices = []
    for i, col_name in enumerate(header):
        if col_name and "IDR" in str(col_name).upper():
            idr_col_indices.append(i + 1)

    yellow_fill = PatternFill(start_color="FFFF00", end_color="FFFF00", fill_type="solid")
    total_dropdown_fill = PatternFill(start_color="BDE2F5", end_color="BDE2F5", fill_type="solid")
    var_dropdown_fill = PatternFill(start_color="E6E6E6", end_color="E6E6E6", fill_type="solid")
    grand_total_fill = PatternFill(start_color="D9EAD3", end_color="D9EAD3", fill_type="solid")
    bold_font = Font(bold=True)

    last_col_idx = ws.max_column
    last_col_letter = get_column_letter(last_col_idx)

    dv = DataValidation(type="list", formula1='"Total,~"', allow_blank=True)
    ws.add_data_validation(dv)

    if ws.max_row > 2:
        dv.add(f"{last_col_letter}2:{last_col_letter}{ws.max_row - 1}")

    if prod_col_idx:
        start = 2
        while start <= ws.max_row:
            current = ws.cell(row=start, column=prod_col_idx).value
            if current == "Total":
                break
            end = start
            while end + 1 <= ws.max_row and ws.cell(row=end + 1, column=prod_col_idx).value == current:
                end += 1
            if current is not None and start < end:
                rng = f"{get_column_letter(prod_col_idx)}{start}:{get_column_letter(prod_col_idx)}{end}"
                ws.merge_cells(rng)
            start = end + 1

    if highlight_condition is not None:
        for i, row in df.reset_index(drop=True).iterrows():
            excel_row = i + 2

            if row.get("Kode Produk", "") == "Total":
                for col in range(1, last_col_idx + 1):
                    cell = ws.cell(row=excel_row, column=col)
                    cell.fill = grand_total_fill
                    cell.font = bold_font
                continue

            is_total = False
            try:
                is_total = highlight_condition(row)
            except Exception:
                pass

            if is_total:
                for col in range(1, last_col_idx):
                    ws.cell(row=excel_row, column=col).fill = yellow_fill
                ws.cell(row=excel_row, column=last_col_idx).fill = total_dropdown_fill
            else:
                ws.cell(row=excel_row, column=last_col_idx).fill = var_dropdown_fill

    rupiah_format = '_-"Rp"* #,##0_-;-"Rp"* #,##0_-;_-"Rp"* "-"_-;_-@_-'
    for col_idx in idr_col_indices:
        col_letter = get_column_letter(col_idx)
        ws.column_dimensions[col_letter].width = 20
        for r in range(2, ws.max_row + 1):
            cell = ws.cell(row=r, column=col_idx)
            if isinstance(cell.value, (int, float)):
                cell.number_format = rupiah_format

    out = io.BytesIO()
    wb.save(out)
    out.seek(0)
    return out


# ==========================================
# HELPER FUNCTIONS (LLM / AI DAILY ADVISOR)
# ==========================================
def generate_llm_daily_advice(
    api_key: str,
    model_name: str,
    context_payload: dict,
    extra_notes: str = "",
    focus_area: str = "Semua Data Hari Ini",
) -> str:
    today_str = datetime.now().strftime("%d %B %Y")

    system_prompt = (
        "Kamu adalah Senior E-Commerce & Performance Marketing Strategist khusus Shopee & CPAS. "
        "Tugasmu adalah membaca ringkasan metrik performa toko hari ini dan memberikan analisis yang tajam, "
        "praktis, berbasis angka, dan langsung bisa dieksekusi tim hari ini.\n\n"
        "Aturan Output:\n"
        "1. Gunakan bahasa Indonesia yang santai, profesional, lugas, dan gunakan kata ganti 'kamu' dan 'aku'.\n"
        "2. Jangan bertele-tele. Langsung masuk ke poin inti.\n"
        "3. Struktur wajib:\n"
        "   - **Ringkasan Eksekutif Hari Ini** (angka kunci: Spend, GMV, ROAS, Konversi, atau Channel terbaik).\n"
        "   - **Temuan Kritis & Kebocoran Budget** (iklan boncos, ROAS di bawah target, atau produk trafik tinggi tapi konversi rendah).\n"
        "   - **Action Plan & Saran Hari Ini** (daftar tindakan spesifik: produk/iklan mana yang harus di-scale up, mana yang harus di-pause/turunkan bid, dan optimasi produk/channel hari ini)."
    )

    user_prompt = f"""
Tanggal Analisis: {today_str}
Fokus Analisis: {focus_area}
Catatan/Konteks Tambahan dari User: {extra_notes if extra_notes.strip() else "Tidak ada catatan khusus (hari operasional normal)."}

Data Performa Toko (JSON):
{json.dumps(context_payload, ensure_ascii=False, indent=2)}

Tolong buatkan ringkasan data dan saran eksekusi paling prioritas untuk hari ini berdasarkan data di atas.
"""

    if not api_key or not api_key.strip():
        return (
            "⚠️ **Gemini API Key belum dikonfigurasi.**\n\n"
            "Masukkan API Key kamu di sidebar sebelah kiri (atau pasang `GEMINI_API_KEY` di `st.secrets`) "
            "untuk mengaktifkan analisis AI otomatis. Sementara itu, berikut ringkasan data mentah yang terkumpul:\n\n"
            f"```json\n{json.dumps(context_payload, ensure_ascii=False, indent=2)}\n```"
        )

    url = f"https://generativelanguage.googleapis.com/v1beta/models/{model_name}:generateContent"
    headers = {
        "Content-Type": "application/json",
        "x-goog-api-key": api_key.strip(),
    }
    payload = {
        "system_instruction": {"parts": [{"text": system_prompt}]},
        "contents": [{"parts": [{"text": user_prompt}]}],
        "generationConfig": {
            "temperature": 0.4,
            "maxOutputTokens": 2048,
        },
    }

    try:
        resp = requests.post(url, headers=headers, json=payload, timeout=45)
        if resp.status_code != 200:
            err_msg = resp.text[:400]
            return f"❌ Gagal memanggil Gemini API (Status {resp.status_code}):\n`{err_msg}`"
        data = resp.json()
        candidates = data.get("candidates", [])
        if not candidates:
            return "⚠️ AI tidak mengembalikan respons. Coba ulangi beberapa saat lagi."
        parts = candidates[0].get("content", {}).get("parts", [])
        return "".join(p.get("text", "") for p in parts)
    except requests.exceptions.Timeout:
        return "❌ Koneksi ke Gemini API melebihi batas waktu (timeout). Silakan coba lagi."
    except requests.exceptions.RequestException as e:
        return f"❌ Terjadi error koneksi ke LLM: {type(e).__name__}"


# ==========================================
# VISUALIZATION HELPERS
# ==========================================
def render_ads_visualizations(ads_data: dict):
    st.subheader("📈 Visualisasi Performa Shopee Ads")
    summary = ads_data["summary"]

    m1, m2, m3, m4 = st.columns(4)
    m1.metric("Total Biaya Iklan", format_rupiah(summary["total_biaya"]))
    m2.metric("Total GMV Langsung", format_rupiah(summary["total_gmv"]))
    m3.metric("Overall ROAS", f"{summary['overall_roas']:.2f}x")
    m4.metric(
        "Iklan Boncos (0 Sales)",
        f"{summary['jumlah_boncos']} Iklan",
        delta=f"-{format_rupiah(summary['biaya_boncos'])}",
        delta_color="inverse",
    )

    c_left, c_right = st.columns([1, 1.4])

    with c_left:
        st.markdown("**Distribusi Status Iklan**")
        dist_df = pd.DataFrame(ads_data["status_counts"])
        if not dist_df.empty and dist_df["Jumlah"].sum() > 0:
            color_scale = alt.Scale(
                domain=["HIJAU (Target)", "KUNING (Perlu Pantau)", "MERAH (Di Bawah Min)", "BONCOS (0 Sales)", "ORGANIK (0 Biaya)"],
                range=["#2ECC71", "#F1C40F", "#E74C3C", "#8E44AD", "#3498DB"],
            )
            donut = (
                alt.Chart(dist_df)
                .mark_arc(innerRadius=55, outerRadius=105)
                .encode(
                    theta=alt.Theta(field="Jumlah", type="quantitative"),
                    color=alt.Color(field="Status", type="nominal", scale=color_scale, legend=alt.Legend(orient="bottom", columns=2)),
                    tooltip=["Status", "Jumlah"],
                )
                .properties(height=300)
            )
            st.altair_chart(donut, use_container_width=True)
        else:
            st.info("Belum ada data distribusi kategori untuk ditampilkan.")

    with c_right:
        st.markdown("**Top 10 Iklan — Perbandingan GMV Langsung vs Biaya**")
        top_df = pd.DataFrame(ads_data["top_campaigns"])
        if not top_df.empty:
            melted = top_df.melt(
                id_vars=["Nama Ringkasan"],
                value_vars=["GMV Langsung", "Biaya"],
                var_name="Metrik",
                value_name="Nominal",
            )
            bar = (
                alt.Chart(melted)
                .mark_bar(cornerRadiusTopRight=4, cornerRadiusBottomRight=4)
                .encode(
                    y=alt.Y("Nama Ringkasan:N", sort="-x", title=None),
                    x=alt.X("Nominal:Q", title="Nominal (Rp)"),
                    color=alt.Color(
                        "Metrik:N",
                        scale=alt.Scale(domain=["GMV Langsung", "Biaya"], range=["#EE4C29", "#95A5A6"]),
                        legend=alt.Legend(orient="top"),
                    ),
                    tooltip=["Nama Ringkasan", "Metrik", alt.Tooltip("Nominal:Q", format=",.0f")],
                )
                .properties(height=300)
            )
            st.altair_chart(bar, use_container_width=True)
        else:
            st.info("Tidak ada data kampanye untuk grafik perbandingan.")


def render_analitik_visualizations(analitik_data: dict):
    st.subheader("📈 Visualisasi Performa Produk & Variasi")
    summary = analitik_data["summary"]

    m1, m2, m3, m4 = st.columns(4)
    m1.metric("Total Produk Induk", f"{summary['total_produk']} Produk")
    m2.metric("Total Kunjungan", f"{summary['total_kunjungan']:,.0f}".replace(",", "."))
    m3.metric("Total Pesanan Siap Kirim", f"{summary['total_pesanan_siap']:,.0f}".replace(",", "."))
    m4.metric("Omzet Siap Dikirim", format_rupiah(summary["total_omzet_siap"]))

    top_prod_df = pd.DataFrame(analitik_data["top_products"])
    if not top_prod_df.empty:
        c1, c2 = st.columns(2)
        with c1:
            st.markdown("**Top 10 Produk — Penjualan Siap Dikirim (IDR)**")
            chart_sales = (
                alt.Chart(top_prod_df)
                .mark_bar(color="#EE4C29", cornerRadiusTopRight=4, cornerRadiusBottomRight=4)
                .encode(
                    y=alt.Y("Produk_Short:N", sort="-x", title=None),
                    x=alt.X("Omzet_Siap_Dikirim:Q", title="Penjualan (Rp)"),
                    tooltip=["Produk_Full", alt.Tooltip("Omzet_Siap_Dikirim:Q", format=",.0f"), "Kunjungan", "Konversi_Persen"],
                )
                .properties(height=320)
            )
            st.altair_chart(chart_sales, use_container_width=True)

        with c2:
            st.markdown("**Top 10 Produk — Kunjungan vs Pembeli Siap Kirim**")
            melted = top_prod_df.melt(
                id_vars=["Produk_Short"],
                value_vars=["Kunjungan", "Pembeli_Siap_Dikirim"],
                var_name="Metrik",
                value_name="Jumlah",
            )
            chart_conv = (
                alt.Chart(melted)
                .mark_bar(cornerRadiusTopRight=4, cornerRadiusBottomRight=4)
                .encode(
                    y=alt.Y("Produk_Short:N", sort="-x", title=None),
                    x=alt.X("Jumlah:Q", title="Jumlah User"),
                    color=alt.Color(
                        "Metrik:N",
                        scale=alt.Scale(domain=["Kunjungan", "Pembeli_Siap_Dikirim"], range=["#BDC3C7", "#27AE60"]),
                        legend=alt.Legend(orient="top"),
                    ),
                    tooltip=["Produk_Short", "Metrik", alt.Tooltip("Jumlah:Q", format=",.0f")],
                )
                .properties(height=320)
            )
            st.altair_chart(chart_conv, use_container_width=True)


def render_out_visualizations(out_data: dict):
    st.subheader("📈 Visualisasi Shopee Out Platform")
    summary = out_data["summary"]

    m1, m2, m3 = st.columns(3)
    m1.metric("Total Produk Unik Terjual", f"{summary['total_terjual']} Produk")
    m2.metric("Total Produk Unik ATC", f"{summary['total_atc']} Produk")
    m3.metric("Channel Teraktif", summary["top_channel"])

    ch_df = pd.DataFrame(out_data["channel_breakdown"])
    if not ch_df.empty:
        st.markdown("**Perbandingan Produk Unik Terjual vs ATC per Channel**")
        melted = ch_df.melt(
            id_vars=["Channel"],
            value_vars=["Produk Terjual", "Produk ATC"],
            var_name="Status",
            value_name="Jumlah Produk",
        )
        bar_ch = (
            alt.Chart(melted)
            .mark_bar(cornerRadiusTopLeft=4, cornerRadiusTopRight=4)
            .encode(
                x=alt.X("Channel:N", title="Channel"),
                y=alt.Y("Jumlah Produk:Q", title="Jumlah Produk Unik"),
                xOffset="Status:N",
                color=alt.Color(
                    "Status:N",
                    scale=alt.Scale(domain=["Produk Terjual", "Produk ATC"], range=["#EE4C29", "#3498DB"]),
                    legend=alt.Legend(orient="top"),
                ),
                tooltip=["Channel", "Status", "Jumlah Produk"],
            )
            .properties(height=300)
        )
        st.altair_chart(bar_ch, use_container_width=True)


# ==========================================
# AUTH SCREEN (LOGIN & REGISTER)
# ==========================================
def render_auth_screen():
    st.markdown(
        """
        <div style="background-color:#EE4C29; padding:18px 22px; border-radius:10px; margin-bottom:20px;">
            <h2 style="color:white; margin:0;">🟠 Shopee & CPAS — Analytics & AI Advisor</h2>
            <p style="color:#FFE6E0; margin:4px 0 0 0; font-size:14px;">Masuk atau daftar untuk menyimpan data, pengaturan, dan riwayat analisis secara terenkripsi.</p>
        </div>
        """,
        unsafe_allow_html=True,
    )

    _, mid, _ = st.columns([1, 1.5, 1])
    with mid:
        tab_login, tab_register = st.tabs(["🔐 Login", "📝 Register"])

        with tab_login:
            with st.form("login_form"):
                u_login = st.text_input("Username", placeholder="contoh: admin_toko")
                p_login = st.text_input("Password", type="password", placeholder="Masukkan password")
                submit_login = st.form_submit_button("Masuk", type="primary", use_container_width=True)

            if submit_login:
                user = authenticate_user(u_login, p_login)
                if user:
                    st.session_state["auth_user"] = user
                    restored = restore_latest_user_workspace(user)
                    st.session_state["login_toast"] = (
                        f"Selamat datang, {user['username']}! {restored} data tersimpan otomatis dipulihkan."
                        if restored > 0
                        else f"Selamat datang, {user['username']}!"
                    )
                    st.rerun()
                else:
                    st.error("Username atau password salah.")

        with tab_register:
            with st.form("register_form"):
                u_reg = st.text_input("Username Baru", placeholder="min. 3 karakter (huruf/angka/_)")
                p_reg = st.text_input("Password Baru", type="password", placeholder="min. 6 karakter")
                p_reg2 = st.text_input("Konfirmasi Password", type="password", placeholder="ulangi password")
                submit_reg = st.form_submit_button("Daftar Akun", type="primary", use_container_width=True)

            if submit_reg:
                if p_reg != p_reg2:
                    st.error("Konfirmasi password tidak cocok.")
                else:
                    ok, msg = register_user(u_reg, p_reg)
                    if ok:
                        st.success(msg)
                    else:
                        st.error(msg)

        st.caption(
            "🔒 Seluruh riwayat laporan, hasil olahan Excel, dan pengaturan pribadi dienkripsi khusus "
            "dengan kunci yang diturunkan dari password akun kamu."
        )


# ==========================================
# MAIN APP: SHOPEE & CPAS
# ==========================================
def main():
    init_db()

    workspace_keys = [
        "ads_result",
        "analitik_result",
        "out_result",
        "ai_advice_ads",
        "ai_advice_analitik",
        "ai_advice_out",
        "ai_advice_combined",
        "saved_user_settings",
    ]
    for state_key in workspace_keys:
        if state_key not in st.session_state:
            st.session_state[state_key] = {} if state_key == "saved_user_settings" else None

    if "auth_user" not in st.session_state:
        st.session_state["auth_user"] = None

    # Wajib login sebelum masuk aplikasi utama
    if st.session_state["auth_user"] is None:
        render_auth_screen()
        return

    current_user = st.session_state["auth_user"]
    saved_settings = st.session_state.get("saved_user_settings") or {}

    if st.session_state.get("login_toast"):
        st.toast(st.session_state.pop("login_toast"))

    # ==========================================
    # SIDEBAR: AKUN, PENGATURAN TERENKRIPSI & LLM
    # ==========================================
    with st.sidebar:
        st.markdown(f"### 👤 {current_user['username']}")
        st.caption("🔒 Data & riwayat akun ini terenkripsi.")
        if st.button("🚪 Logout", use_container_width=True):
            st.session_state["auth_user"] = None
            for k in workspace_keys:
                st.session_state[k] = {} if k == "saved_user_settings" else None
            st.rerun()

        st.markdown("---")
        st.markdown("## 🤖 AI Daily Advisor")
        st.caption("Hubungkan Gemini API untuk merangkum data & menyusun saran eksekusi hari ini.")

        # AMAN: jangan pernah isi value= dengan API key server maupun key tersimpan agar tidak bocor ke DOM browser
        server_api_key = get_server_api_key()
        saved_personal_key = str(saved_settings.get("personal_api_key", "")).strip()

        has_any_stored_key = bool(saved_personal_key or server_api_key)
        user_api_key_input = st.text_input(
            "Gemini API Key (Opsional)" if has_any_stored_key else "Gemini API Key",
            value="",
            type="password",
            placeholder="Kosongkan untuk pakai key tersimpan" if has_any_stored_key else "AIzaSy...",
            help="Key yang tersimpan tidak pernah ditampilkan kembali ke browser demi keamanan.",
        )

        if user_api_key_input.strip():
            api_key = user_api_key_input.strip()
        elif saved_personal_key:
            api_key = saved_personal_key
            st.caption("🔒 Menggunakan API Key pribadi tersimpan (terenkripsi).")
        elif server_api_key:
            api_key = server_api_key
            st.caption("🔒 Menggunakan API Key server (tersembunyi dari browser).")
        else:
            api_key = ""

        model_options = ["gemini-2.5-flash", "gemini-2.5-pro"]
        saved_model = saved_settings.get("model_name", "gemini-2.5-flash")
        default_model_idx = model_options.index(saved_model) if saved_model in model_options else 0

        model_name = st.selectbox(
            "Model Gemini",
            options=model_options,
            index=default_model_idx,
        )

        extra_notes = st.text_area(
            "Konteks / Target Hari Ini (Opsional)",
            value=str(saved_settings.get("extra_notes", "")),
            placeholder="Contoh: Hari ini tanggal kembar, fokus scale up produk stok banyak dan cut iklan ROAS < 8.",
            height=90,
        )

        c_save, c_clear_key = st.columns(2)
        with c_save:
            if st.button("💾 Simpan Preferensi", use_container_width=True):
                new_settings = {
                    "personal_api_key": user_api_key_input.strip() if user_api_key_input.strip() else saved_personal_key,
                    "model_name": model_name,
                    "extra_notes": extra_notes,
                }
                save_user_settings(current_user, new_settings)
                st.session_state["saved_user_settings"] = new_settings
                st.toast("Preferensi tersimpan secara terenkripsi!")
        with c_clear_key:
            if saved_personal_key and st.button("🗑️ Hapus Key", use_container_width=True):
                new_settings = {
                    "personal_api_key": "",
                    "model_name": model_name,
                    "extra_notes": extra_notes,
                }
                save_user_settings(current_user, new_settings)
                st.session_state["saved_user_settings"] = new_settings
                st.toast("API Key pribadi dihapus dari akun.")
                st.rerun()

        st.markdown("---")
        st.markdown("**📦 Status Data Aktif Sesi Ini:**")
        st.write(f"{'✅' if st.session_state['ads_result'] else '⚪'} Shopee Ads")
        st.write(f"{'✅' if st.session_state['analitik_result'] else '⚪'} Analitik Produk")
        st.write(f"{'✅' if st.session_state['out_result'] else '⚪'} Shopee Out Platform")

        if any([st.session_state["ads_result"], st.session_state["analitik_result"], st.session_state["out_result"]]):
            if st.button("🧹 Bersihkan Tampilan Sesi", use_container_width=True):
                for k in ["ads_result", "analitik_result", "out_result", "ai_advice_ads", "ai_advice_analitik", "ai_advice_out", "ai_advice_combined"]:
                    st.session_state[k] = None
                st.rerun()

    # ==========================================
    # HEADER UTAMA
    # ==========================================
    st.markdown(
        """
        <div style="background-color:#EE4C29; padding:16px 20px; border-radius:10px; margin-bottom:16px;">
            <h2 style="color:white; margin:0;">🟠 Shopee & CPAS — Analytics, Visualisasi & AI Advisor</h2>
            <p style="color:#FFE6E0; margin:4px 0 0 0; font-size:14px;">Olah laporan Excel/CSV otomatis, pantau grafik performa, dan simpan riwayat terenkripsi untuk dipakai ulang secara instan.</p>
        </div>
        """,
        unsafe_allow_html=True,
    )

    tab_ads, tab_analitik, tab_out, tab_ai, tab_history, tab_link, tab_panduan = st.tabs([
        "Shopee Ads",
        "Analitik Produk",
        "Shopee Out Platform",
        "AI Daily Advisor",
        "🗂️ Riwayat Tersimpan",
        "UTM Link Cleaner",
        "Panduan",
    ])

    # =========================================================================
    # TAB 1: SHOPEE ADS
    # =========================================================================
    with tab_ads:
        with st.expander("Pengaturan Ambang Batas (Threshold) KPI"):
            t_col1, t_col2, t_col3 = st.columns(3)
            with t_col1:
                roas_min = st.number_input("Batas ROAS Merah (<)", value=8.0, step=0.5, key="shopee_roas_min")
            with t_col2:
                roas_target = st.number_input("Target ROAS Hijau (≥)", value=10.0, step=0.5, key="shopee_roas_target")
            with t_col3:
                min_cost = st.number_input("Batas Biaya Tanpa Konversi (Rp)", value=10000, step=5000, key="shopee_min_cost")

            if roas_min > roas_target:
                st.warning("⚠️ Batas ROAS Merah lebih besar dari Target ROAS Hijau. Kategori Kuning tidak akan muncul.")

        st.header("Shopee Ads - CSV to Excel & Visualisasi")
        st.markdown("Upload CSV iklan Shopee → otomatis rapi → tersimpan terenkripsi di riwayat akun")

        st.markdown("##### Pengaturan Filter Laporan")
        csv_mode = st.selectbox(
            "Mode CSV",
            options=["CSV Keseluruhan (Normal)", "CSV Grup Iklan (hanya iklan produk)"],
            index=0,
            key="shopee_csv_mode_main",
        )

        st.markdown("Pilih kategori warna yang ingin disertakan di **RINGKASAN_IKLAN**")
        col1, col2, col3, col4 = st.columns(4)
        with col1:
            include_merah = st.checkbox("Sertakan MERAH", value=True, key="inc_merah_main")
        with col2:
            include_kuning = st.checkbox("Sertakan KUNING", value=True, key="inc_kuning_main")
        with col3:
            include_hijau = st.checkbox("Sertakan HIJAU", value=True, key="inc_hijau_main")
        with col4:
            include_biru = st.checkbox("Sertakan BIRU", value=True, key="inc_biru_main")

        st.markdown("---")

        use_demo_shopee = st.checkbox("Gunakan Data Contoh", key="demo_shopee_ads")
        uploaded_file = st.file_uploader("Upload file CSV iklan Shopee", type=["csv"], key="csviklan_uploader_shopee")

        if uploaded_file or use_demo_shopee:
            if st.button("Proses Data & Tampilkan Visualisasi", key="process_csviklan_shopee"):
                try:
                    with st.spinner("Memproses data iklan Shopee..."):
                        if use_demo_shopee and not uploaded_file:
                            df = pd.DataFrame({
                                "Nama Iklan": [
                                    "Sepatu Sneakers Pria Kasual - Broad",
                                    "Tas Ransel Laptop Waterproof - Exact",
                                    "Jaket Windbreaker Outdoor - Testing",
                                    "Kaos Polos Cotton Combed - Promo",
                                    "Topi Baseball Polos - Organik",
                                    "Kemeja Flanel Lengan Panjang - Broad",
                                ],
                                "Biaya": [150000, 200000, 45000, 120000, 0, 85000],
                                "Penjualan Langsung (GMV Langsung)": [1850000, 1750000, 0, 480000, 250000, 0],
                                "Produk Terjual": [12, 10, 0, 4, 2, 1],
                                "Efektifitas Iklan": [12.33, 8.75, 0.0, 4.0, 0.0, 0.0],
                            })
                            original_name = "demo_shopee_ads.csv"
                        else:
                            raw_bytes = read_uploaded_bytes(uploaded_file)
                            df = load_uploaded_csv_bytes(raw_bytes)
                            df = normalize_nama_iklan_column(df)
                            original_name = uploaded_file.name

                        required_ads_cols = [
                            "Nama Iklan",
                            "Biaya",
                            "Penjualan Langsung (GMV Langsung)",
                            "Produk Terjual",
                            "Efektifitas Iklan",
                        ]
                        missing_ads_cols = [c for c in required_ads_cols if c not in df.columns]
                        if missing_ads_cols:
                            raise ValueError(f"Kolom wajib tidak ditemukan di CSV: {', '.join(missing_ads_cols)}")

                        df["IS_AGGREGATE"] = df["Nama Iklan"].astype(str).str.lower().str.match(r"^\s*(?:grup|total)\b")

                        for col in ["Efektifitas Iklan", "Produk Terjual", "Penjualan Langsung (GMV Langsung)", "Biaya"]:
                            df[col] = df[col].apply(parse_indonesian_number)

                        df["IS_HIJAU_TIPE_A"] = df["Biaya"].notna() & (df["Biaya"] == 0) & (df["Produk Terjual"].fillna(0) > 0)
                        df["IS_BIRU"] = (df["Produk Terjual"].fillna(0) > 0) & (
                            df["Penjualan Langsung (GMV Langsung)"].isna() | (df["Penjualan Langsung (GMV Langsung)"] == 0)
                        )
                        df["Nama Ringkasan"] = df["Nama Iklan"].where(df["IS_AGGREGATE"], df["Nama Iklan"].apply(short_nama_iklan))
                        df["Kategori"] = df.apply(
                            lambda row: get_iklan_color(
                                row, csv_mode, roas_min=roas_min, roas_target=roas_target, min_cost=min_cost
                            ),
                            axis=1,
                        )

                        if csv_mode == "CSV Grup Iklan (hanya iklan produk)":
                            df_agg = df[df["IS_AGGREGATE"]].copy()
                            df_non_agg = df[~df["IS_AGGREGATE"]].copy()
                            df = pd.concat([df_non_agg, df_agg], ignore_index=True)

                            urutan_col = None
                            for c in df.columns:
                                if str(c).strip().lower() in ["urutan", "no", "no."]:
                                    urutan_col = c
                                    break

                            if urutan_col:
                                new_vals = list(range(1, len(df_non_agg) + 1)) + [""] * len(df_agg)
                                df[urutan_col] = new_vals

                        has_non_aggregate = (~df["IS_AGGREGATE"]).any()
                        excluded_agg_count = int(df["IS_AGGREGATE"].sum()) if has_non_aggregate else 0
                        df_calc = df[~df["IS_AGGREGATE"]].copy() if has_non_aggregate else df.copy()

                        df_nonagg = df_calc[~df_calc["IS_HIJAU_TIPE_A"]].copy()

                        ordered_for_numbering = []
                        for _, row in df_nonagg.iterrows():
                            kat = row.get("Kategori")
                            if pd.notna(kat):
                                ordered_for_numbering.append({"nama": row["Nama Ringkasan"], "kategori": kat})
                            if row.get("IS_BIRU", False):
                                ordered_for_numbering.append({"nama": row["Nama Ringkasan"], "kategori": "BIRU"})

                        per_col = {"MERAH": [], "KUNING": [], "HIJAU": [], "BIRU": []}
                        if csv_mode != "CSV Keseluruhan (Normal)":
                            for kat in ["MERAH", "KUNING", "HIJAU"]:
                                names = df_nonagg[df_nonagg["Kategori"] == kat]["Nama Ringkasan"].tolist()
                                names = list(dict.fromkeys(names))
                                per_col[kat] = [f"{n}," for n in names]

                            names_biru = df_nonagg[df_nonagg["IS_BIRU"]]["Nama Ringkasan"].tolist()
                            names_biru = list(dict.fromkeys(names_biru))
                            per_col["BIRU"] = [f"{n}," for n in names_biru]

                        tanpa_konversi_df = (
                            df_nonagg[(df_nonagg["Produk Terjual"].fillna(0) == 0) & (df_nonagg["Biaya"].fillna(0) >= min_cost)][
                                ["Nama Ringkasan", "Biaya"]
                            ]
                            .rename(columns={"Nama Ringkasan": "Nama Iklan"})
                            .sort_values("Biaya", ascending=False)
                        )

                        hijau_cols = ["Nama Ringkasan", "Produk Terjual", "Efektifitas Iklan", "Biaya"]
                        available_cols = [c for c in hijau_cols if c in df_calc.columns]
                        hijau_tipe_a_df = df_calc[df_calc["IS_HIJAU_TIPE_A"]][available_cols].copy()
                        if "Nama Ringkasan" in hijau_tipe_a_df.columns:
                            hijau_tipe_a_df = hijau_tipe_a_df.rename(columns={"Nama Ringkasan": "Nama Iklan"})

                        filtered_per_col = {"MERAH": [], "KUNING": [], "HIJAU": [], "BIRU": []}
                        if include_merah:
                            filtered_per_col["MERAH"] = per_col["MERAH"]
                        if include_kuning:
                            filtered_per_col["KUNING"] = per_col["KUNING"]
                        if include_hijau:
                            filtered_per_col["HIJAU"] = per_col["HIJAU"]
                        if include_biru:
                            filtered_per_col["BIRU"] = per_col["BIRU"]

                        df_export = df.drop(columns=["IS_AGGREGATE", "IS_HIJAU_TIPE_A", "IS_BIRU"], errors="ignore")
                        buffer = io.BytesIO()
                        base_name = original_name.rsplit(".", 1)[0]
                        filename = f"{base_name}_colored.xlsx"

                        if min_cost >= 1000 and min_cost % 1000 == 0:
                            sheet_tanpa_konversi = f">{int(min_cost // 1000)}K_TANPA_KONVERSI"
                        else:
                            sheet_tanpa_konversi = f">{int(min_cost)}_TANPA_KONVERSI"
                        sheet_tanpa_konversi = sheet_tanpa_konversi[:31]

                        with pd.ExcelWriter(buffer, engine="openpyxl") as writer:
                            try:
                                styled = df_export.style.apply(
                                    lambda row: highlight_row(
                                        row, roas_min=roas_min, roas_target=roas_target, min_cost=min_cost
                                    ),
                                    axis=1,
                                )
                                styled.to_excel(writer, sheet_name="DATA_IKLAN", index=False)
                            except Exception:
                                df_export.to_excel(writer, sheet_name="DATA_IKLAN", index=False)

                            wb = writer.book
                            if "RINGKASAN_IKLAN" in wb.sheetnames:
                                wb.remove(wb["RINGKASAN_IKLAN"])
                            ws_ring = wb.create_sheet("RINGKASAN_IKLAN")

                            if csv_mode == "CSV Keseluruhan (Normal)":
                                ws_ring.cell(row=1, column=1, value="DAFTAR IKLAN (URUT)")
                                ws_ring.cell(row=1, column=1).font = Font(bold=True)

                                semua_nama = []
                                for item in ordered_for_numbering:
                                    kat = item["kategori"]
                                    if (
                                        (kat == "MERAH" and include_merah)
                                        or (kat == "KUNING" and include_kuning)
                                        or (kat == "HIJAU" and include_hijau)
                                        or (kat == "BIRU" and include_biru)
                                    ):
                                        semua_nama.append(item["nama"])

                                semua_nama = list(dict.fromkeys(semua_nama))

                                if semua_nama:
                                    text_gabungan = "\n".join([f"{i+1}. {nama}" for i, nama in enumerate(semua_nama)])
                                    cell = ws_ring.cell(row=2, column=1, value=text_gabungan)
                                    cell.alignment = Alignment(wrap_text=True, vertical="top")
                                    cell.font = Font(color="000000")

                                ws_ring.column_dimensions["A"].width = 60

                            else:
                                headers = ["MERAH", "KUNING", "HIJAU", "BIRU"]
                                color_map = {
                                    "MERAH": "FF0000",
                                    "KUNING": "000000",
                                    "HIJAU": "00AA00",
                                    "BIRU": "0066CC",
                                }

                                for c_idx, h in enumerate(headers, start=1):
                                    cell = ws_ring.cell(row=1, column=c_idx, value=h)
                                    cell.font = Font(bold=True)

                                for c_idx, key in enumerate(headers, start=1):
                                    items = filtered_per_col.get(key, [])
                                    if items:
                                        joined = " ".join(items)
                                        if not joined.strip().endswith(","):
                                            joined = joined + ","
                                        cell = ws_ring.cell(row=2, column=c_idx, value=joined)
                                        cell.font = Font(color=color_map[key])
                                        cell.alignment = Alignment(wrap_text=True, vertical="top")
                                    else:
                                        ws_ring.cell(row=2, column=c_idx, value="")

                                for i in range(1, 5):
                                    col_letter = get_column_letter(i)
                                    ws_ring.column_dimensions[col_letter].width = 40

                            tanpa_konversi_df.to_excel(writer, sheet_name=sheet_tanpa_konversi, index=False)
                            ws_tc = writer.book[sheet_tanpa_konversi]
                            for r in range(2, ws_tc.max_row + 1):
                                for c in range(1, ws_tc.max_column + 1):
                                    cell = ws_tc.cell(row=r, column=c)
                                    cell.font = Font(color="FF0000")

                            hijau_tipe_a_df.to_excel(writer, sheet_name="SALES_0_BIAYA", index=False)
                            ws_hi = writer.book["SALES_0_BIAYA"]
                            for r in range(2, ws_hi.max_row + 1):
                                for c in range(1, ws_hi.max_column + 1):
                                    cell = ws_hi.cell(row=r, column=c)
                                    cell.font = Font(color="006400")

                            buffer.seek(0)

                        total_biaya = float(df_calc["Biaya"].fillna(0).sum())
                        total_gmv = float(df_calc["Penjualan Langsung (GMV Langsung)"].fillna(0).sum())
                        total_terjual = int(df_calc["Produk Terjual"].fillna(0).sum())
                        overall_roas = safe_div(total_gmv, total_biaya)

                        cnt_hijau = int((df_calc["Kategori"] == "HIJAU").sum())
                        cnt_kuning = int((df_calc["Kategori"] == "KUNING").sum())
                        cnt_merah = int((df_calc["Kategori"] == "MERAH").sum())
                        cnt_boncos = len(tanpa_konversi_df)
                        cnt_organik = len(hijau_tipe_a_df)

                        top_campaigns_df = (
                            df_calc.groupby("Nama Ringkasan", as_index=False)
                            .agg(
                                Biaya=("Biaya", "sum"),
                                GMV_Langsung=("Penjualan Langsung (GMV Langsung)", "sum"),
                                Terjual=("Produk Terjual", "sum"),
                            )
                            .sort_values(by=["GMV_Langsung", "Biaya"], ascending=False)
                            .head(10)
                            .rename(columns={"GMV_Langsung": "GMV Langsung"})
                        )

                        ads_payload = {
                            "excel_bytes": buffer.getvalue(),
                            "filename": filename,
                            "excluded_agg_count": excluded_agg_count,
                            "summary": {
                                "total_biaya": total_biaya,
                                "total_gmv": total_gmv,
                                "total_terjual": total_terjual,
                                "overall_roas": round(overall_roas, 2),
                                "roas_min_threshold": roas_min,
                                "roas_target_threshold": roas_target,
                                "jumlah_boncos": cnt_boncos,
                                "biaya_boncos": float(tanpa_konversi_df["Biaya"].sum()) if not tanpa_konversi_df.empty else 0.0,
                            },
                            "status_counts": [
                                {"Status": "HIJAU (Target)", "Jumlah": cnt_hijau},
                                {"Status": "KUNING (Perlu Pantau)", "Jumlah": cnt_kuning},
                                {"Status": "MERAH (Di Bawah Min)", "Jumlah": cnt_merah},
                                {"Status": "BONCOS (0 Sales)", "Jumlah": cnt_boncos},
                                {"Status": "ORGANIK (0 Biaya)", "Jumlah": cnt_organik},
                            ],
                            "top_campaigns": top_campaigns_df.to_dict(orient="records"),
                            "top_boncos_list": tanpa_konversi_df.head(10).to_dict(orient="records"),
                            "top_winning_list": df_calc[df_calc["Kategori"] == "HIJAU"][
                                ["Nama Ringkasan", "Biaya", "Penjualan Langsung (GMV Langsung)", "Efektifitas Iklan"]
                            ]
                            .sort_values(by="Penjualan Langsung (GMV Langsung)", ascending=False)
                            .head(10)
                            .to_dict(orient="records"),
                        }

                        st.session_state["ads_result"] = ads_payload
                        save_history_entry(
                            current_user,
                            "shopee_ads",
                            f"{original_name} (ROAS {round(overall_roas, 2)}x)",
                            ads_payload,
                        )
                        st.toast("🔒 Hasil Shopee Ads tersimpan terenkripsi di riwayat!")

                except Exception as e:
                    st.error(f"Terjadi error saat memproses file: {e}")

        if st.session_state["ads_result"] is not None:
            ads_res = st.session_state["ads_result"]
            st.success("Data Shopee Ads siap! Unduh Excel atau cek grafik & saran AI di bawah 👇")
            if ads_res.get("excluded_agg_count", 0) > 0:
                st.info(
                    f"ℹ️ Terdeteksi {ads_res['excluded_agg_count']} baris ringkasan ('Grup'/'Total') "
                    "yang otomatis dikecualikan dari perhitungan KPI agar tidak terhitung dua kali."
                )

            dl_col, ai_col = st.columns([1, 1])
            with dl_col:
                st.download_button(
                    "⬇️ Download Excel Laporan Shopee Ads",
                    ads_res["excel_bytes"],
                    ads_res["filename"],
                    mime="application/vnd.openxmlformats-officedocument.spreadsheetml.sheet",
                    key="download_shopee_report",
                    use_container_width=True,
                )
            with ai_col:
                if st.button("Minta Ringkasan & Saran AI (Shopee Ads)", key="ai_btn_ads", use_container_width=True):
                    with st.spinner("AI sedang menganalisis performa iklanmu..."):
                        payload = {
                            "shopee_ads": {
                                "summary": ads_res["summary"],
                                "distribusi_status": ads_res["status_counts"],
                                "top_winning_iklan": ads_res["top_winning_list"],
                                "top_iklan_boncos_tanpa_konversi": ads_res["top_boncos_list"],
                            }
                        }
                        advice = generate_llm_daily_advice(
                            api_key=api_key,
                            model_name=model_name,
                            context_payload=payload,
                            extra_notes=extra_notes,
                            focus_area="Optimasi Shopee Ads & Alokasi Budget Hari Ini",
                        )
                        st.session_state["ai_advice_ads"] = advice
                        save_history_entry(current_user, "ai_ads", f"AI Saran — {ads_res['filename']}", advice)

            st.markdown("---")
            render_ads_visualizations(ads_res)

            if st.session_state["ai_advice_ads"]:
                st.markdown("---")
                st.subheader("Insight & Saran AI Hari Ini (Shopee Ads)")
                st.markdown(st.session_state["ai_advice_ads"])

    # =========================================================================
    # TAB 2: ANALITIK PRODUK
    # =========================================================================
    with tab_analitik:
        st.header("Rapikan file XLSX/CSV — Produk & Variasi")
        st.markdown(
            "Upload file .xlsx atau .csv lalu tekan **Process**. Hasil otomatis tersimpan terenkripsi di akun kamu dan bisa diunduh kembali kapan saja."
        )

        uploaded = st.file_uploader("Upload file (.xlsx or .csv)", type=["xlsx", "xls", "csv"], key="rapiin_variasi_shopee")

        if uploaded is not None:
            base_name = uploaded.name.rsplit(".", 1)[0]
            df_raw = None

            try:
                if uploaded.name.lower().endswith((".xlsx", ".xls")):
                    df_raw = pd.read_excel(uploaded, dtype=object)
                else:
                    raw_bytes = read_uploaded_bytes(uploaded)
                    first_line = raw_bytes.decode("utf-8-sig", errors="ignore").splitlines()[0] if raw_bytes else ""
                    sep = ";" if first_line.count(";") > first_line.count(",") else ","
                    df_raw = pd.read_csv(io.BytesIO(raw_bytes), sep=sep, dtype=object, encoding="utf-8-sig")
            except Exception as e:
                st.error(f"Gagal membaca file: {e}")

            if df_raw is not None:
                df_raw = normalize_cols(df_raw)

                with st.expander("Preview Data Asli (200 baris pertama)"):
                    st.dataframe(df_raw.head(200))

                if st.button("Process", key="process_variasi_shopee"):
                    df = df_raw.copy()
                    df = drop_kode_variasi_cols(df)

                    numeric_cols_guess = [
                        "Pengunjung Produk (Kunjungan)", "Halaman Produk Dilihat", "Pengunjung Melihat Tanpa Membeli",
                        "Klik Pencarian", "Suka", "Pengunjung Produk (Menambahkan Produk ke Keranjang)",
                        "Dimasukkan ke Keranjang (Produk)", "Total Pembeli (Pesanan Dibuat)", "Produk (Pesanan Dibuat)",
                        "Total Penjualan (Pesanan Dibuat) (IDR)", "Total Pembeli (Pesanan Siap Dikirim)",
                        "Produk (Pesanan Siap Dikirim)", "Penjualan (Pesanan Siap Dikirim) (IDR)",
                    ]
                    rate_cols_config = {
                        "Tingkat Pengunjung Melihat Tanpa Membeli": ("Pengunjung Melihat Tanpa Membeli", "Pengunjung Produk (Kunjungan)"),
                        "Tingkat Konversi Produk Dimasukkan ke Keranjang": ("Pengunjung Produk (Menambahkan Produk ke Keranjang)", "Pengunjung Produk (Kunjungan)"),
                        "Tingkat Konversi (Pesanan yang Dibuat)": ("Total Pembeli (Pesanan Dibuat)", "Pengunjung Produk (Kunjungan)"),
                        "Tingkat Konversi (Pesanan Siap Dikirim)": ("Total Pembeli (Pesanan Siap Dikirim)", "Pengunjung Produk (Kunjungan)"),
                        "Tingkat Konversi (Pesanan Siap Dikirim dibagi Pesanan Dibuat)": ("Total Pembeli (Pesanan Siap Dikirim)", "Total Pembeli (Pesanan Dibuat)"),
                    }

                    if "Kode Produk" not in df.columns or "Nama Variasi" not in df.columns:
                        st.error("File harus berisi kolom 'Kode Produk' dan 'Nama Variasi'.")
                    else:
                        df["__NamaVariasiRaw"] = df["Nama Variasi"].astype(object)
                        df["NamaVariasiBase"] = df["Nama Variasi"].apply(extract_variation_base)
                        df["__is_total_row"] = df["NamaVariasiBase"].fillna("").apply(lambda s: s == "")

                        product_order = []
                        seen = set()
                        for _, r in df.iterrows():
                            kp = r.get("Kode Produk")
                            if kp not in seen:
                                seen.add(kp)
                                product_order.append(kp)

                        variation_mask = ~df["__is_total_row"]
                        agg_numeric = {}
                        for c in df.columns:
                            if c in numeric_cols_guess:
                                df[c] = df[c].apply(clean_idr_number)
                                df[c] = pd.to_numeric(df[c], errors="coerce").fillna(0)
                                agg_numeric[c] = "sum"

                        other_keep = ["SKU Induk", "Produk"] + list(rate_cols_config.keys())
                        agg_other = {c: "first" for c in other_keep if c in df.columns}

                        group_cols = ["Kode Produk", "NamaVariasiBase"]
                        if variation_mask.any():
                            grouped = df[variation_mask].groupby(group_cols, dropna=False, as_index=False).agg({**agg_numeric, **agg_other})
                            grouped = grouped.rename(columns={"NamaVariasiBase": "Nama Variasi"})
                        else:
                            grouped = pd.DataFrame(columns=["Kode Produk", "Nama Variasi"] + list(agg_numeric.keys()) + list(agg_other.keys()))

                        totals = []
                        for kp in product_order:
                            totals_rows = df[(df["Kode Produk"] == kp) & (df["__is_total_row"])]
                            if not totals_rows.empty:
                                tot = {"Kode Produk": kp}
                                for c in df.columns:
                                    if c in other_keep:
                                        tot[c] = totals_rows.iloc[0].get(c)
                                for c in agg_numeric.keys():
                                    tot[c] = totals_rows[c].astype(float).sum()
                                tot["Nama Variasi"] = ""
                                totals.append(pd.Series(tot))
                            else:
                                gi = grouped[grouped["Kode Produk"] == kp]
                                if not gi.empty:
                                    tot = {"Kode Produk": kp, "Nama Variasi": ""}
                                    for c in agg_numeric.keys():
                                        tot[c] = gi[c].sum()
                                    for c in other_keep:
                                        any_row = df[df["Kode Produk"] == kp]
                                        if not any_row.empty:
                                            tot[c] = any_row.iloc[0].get(c)
                                    totals.append(pd.Series(tot))
                                else:
                                    any_row = df[df["Kode Produk"] == kp]
                                    if not any_row.empty:
                                        row0 = any_row.iloc[0].copy()
                                        row0["Nama Variasi"] = ""
                                        totals.append(row0)

                        totals_df = pd.DataFrame(totals).reset_index(drop=True)
                        sort_col_induk = "Penjualan (Pesanan Siap Dikirim) (IDR)"
                        if sort_col_induk in totals_df.columns:
                            totals_df[sort_col_induk] = pd.to_numeric(totals_df[sort_col_induk], errors="coerce").fillna(0)
                            totals_df = totals_df.sort_values(by=sort_col_induk, ascending=False)

                        product_order = totals_df["Kode Produk"].tolist()
                        final_rows = []
                        for kp in product_order:
                            tot_row = totals_df[totals_df["Kode Produk"] == kp]
                            if not tot_row.empty:
                                final_rows.append(tot_row.iloc[0].to_dict())

                            var_rows = grouped[grouped["Kode Produk"] == kp].copy()
                            if sort_col_induk in var_rows.columns:
                                var_rows[sort_col_induk] = pd.to_numeric(var_rows[sort_col_induk], errors="coerce").fillna(0)
                                var_rows = var_rows.sort_values(by=sort_col_induk, ascending=False)

                            for _, vr in var_rows.iterrows():
                                final_rows.append(vr.to_dict())

                        df_final = pd.DataFrame(final_rows).fillna("")

                        for rate_col, (num_col, den_col) in rate_cols_config.items():
                            if num_col in df_final.columns and den_col in df_final.columns:
                                df_final[rate_col] = df_final.apply(
                                    lambda r: format_percentage(safe_div(r.get(num_col, 0), r.get(den_col, 0))), axis=1
                                )

                        def highlight_cond(row):
                            nv = row.get("Nama Variasi", "")
                            return nv == "-" or str(nv).strip() == ""

                        df_final["Nama Variasi"] = df_final["Nama Variasi"].replace({"": "-"})

                        final_cols = []
                        for c in df.columns:
                            if c == "Nama Variasi":
                                continue
                            if c in df_final.columns:
                                final_cols.append(c)
                                if c == "Produk":
                                    final_cols.append("Nama Variasi")

                        if "Nama Variasi" not in final_cols:
                            if "Kode Produk" in final_cols:
                                idx = final_cols.index("Kode Produk") + 1
                                final_cols.insert(idx, "Nama Variasi")
                            else:
                                final_cols.insert(0, "Nama Variasi")

                        for c in df_final.columns:
                            if c not in final_cols and not c.startswith("__"):
                                final_cols.append(c)

                        if "Tipe Baris" in final_cols:
                            final_cols.remove("Tipe Baris")

                        df_final["Tipe Baris"] = df_final.apply(lambda r: "Total" if highlight_cond(r) else "~", axis=1)
                        final_cols.append("Tipe Baris")
                        df_final = df_final[final_cols]

                        total_rows_only = df_final[df_final["Tipe Baris"] == "Total"].copy()
                        grand_total_data = {}
                        for c in final_cols:
                            if c == "Kode Produk":
                                grand_total_data[c] = "Total"
                            elif c in numeric_cols_guess:
                                grand_total_data[c] = pd.to_numeric(total_rows_only[c], errors="coerce").fillna(0).sum()
                            else:
                                grand_total_data[c] = "-"

                        df_final = pd.concat([df_final, pd.DataFrame([grand_total_data])], ignore_index=True)

                        excel_bytes = to_excel_bytes_with_styling(
                            df_final, product_merge_col="Kode Produk", highlight_condition=highlight_cond
                        )

                        csv_buf = io.BytesIO()
                        csv_buf.write(df_final.to_csv(index=False).encode("utf-8"))
                        csv_buf.seek(0)

                        top_records = []
                        for _, r in total_rows_only.head(10).iterrows():
                            prod_name = str(r.get("Produk", r.get("Kode Produk", "-")))
                            kunjungan = float(pd.to_numeric(r.get("Pengunjung Produk (Kunjungan)", 0), errors="coerce") or 0)
                            pembeli_siap = float(pd.to_numeric(r.get("Total Pembeli (Pesanan Siap Dikirim)", 0), errors="coerce") or 0)
                            omzet_siap = float(pd.to_numeric(r.get("Penjualan (Pesanan Siap Dikirim) (IDR)", 0), errors="coerce") or 0)
                            top_records.append({
                                "Produk_Full": prod_name,
                                "Produk_Short": prod_name[:28] + "..." if len(prod_name) > 28 else prod_name,
                                "Kunjungan": kunjungan,
                                "Pembeli_Siap_Dikirim": pembeli_siap,
                                "Omzet_Siap_Dikirim": omzet_siap,
                                "Konversi_Persen": format_percentage(safe_div(pembeli_siap, kunjungan)),
                            })

                        analitik_payload = {
                            "df_final": df_final,
                            "excel_bytes": excel_bytes.getvalue(),
                            "csv_bytes": csv_buf.getvalue(),
                            "base_name": base_name,
                            "summary": {
                                "total_produk": len(total_rows_only),
                                "total_kunjungan": float(pd.to_numeric(total_rows_only.get("Pengunjung Produk (Kunjungan)", 0), errors="coerce").fillna(0).sum()),
                                "total_pesanan_siap": float(pd.to_numeric(total_rows_only.get("Produk (Pesanan Siap Dikirim)", 0), errors="coerce").fillna(0).sum()),
                                "total_omzet_siap": float(pd.to_numeric(total_rows_only.get("Penjualan (Pesanan Siap Dikirim) (IDR)", 0), errors="coerce").fillna(0).sum()),
                            },
                            "top_products": top_records,
                        }
                        st.session_state["analitik_result"] = analitik_payload
                        save_history_entry(
                            current_user,
                            "analitik_produk",
                            f"{uploaded.name} ({len(total_rows_only)} produk)",
                            analitik_payload,
                        )
                        st.toast("🔒 Hasil Analitik Produk tersimpan terenkripsi di riwayat!")

        if st.session_state["analitik_result"] is not None:
            an_res = st.session_state["analitik_result"]
            st.success("Selesai diproses! Unduh file atau cek visualisasi & saran AI di bawah.")

            c_dl1, c_dl2, c_ai = st.columns([1, 1, 1])
            with c_dl1:
                st.download_button(
                    label="⬇️ Unduh XLSX (Merge & Highlight)",
                    data=an_res["excel_bytes"],
                    file_name=f"{an_res['base_name']}_sorted.xlsx",
                    mime="application/vnd.openxmlformats-officedocument.spreadsheetml.sheet",
                    key="dl_rapi_xlsx_shopee",
                    use_container_width=True,
                )
            with c_dl2:
                st.download_button(
                    label="⬇️ Unduh CSV",
                    data=an_res["csv_bytes"],
                    file_name=f"{an_res['base_name']}_sorted.csv",
                    mime="text/csv",
                    key="dl_rapi_csv_shopee",
                    use_container_width=True,
                )
            with c_ai:
                if st.button("Minta Saran AI (Analitik Produk)", key="ai_btn_analitik", use_container_width=True):
                    with st.spinner("AI sedang menganalisis performa produk..."):
                        payload = {
                            "analitik_produk": {
                                "summary": an_res["summary"],
                                "top_10_produk": an_res["top_products"],
                            }
                        }
                        advice = generate_llm_daily_advice(
                            api_key=api_key,
                            model_name=model_name,
                            context_payload=payload,
                            extra_notes=extra_notes,
                            focus_area="Optimasi Produk, Variasi & Konversi Toko Hari Ini",
                        )
                        st.session_state["ai_advice_analitik"] = advice
                        save_history_entry(current_user, "ai_analitik", f"AI Saran — {an_res['base_name']}", advice)

            st.markdown("---")
            render_analitik_visualizations(an_res)

            with st.expander("Preview Hasil Tabel (50 Baris Terakhir)"):
                st.dataframe(an_res["df_final"].tail(50), use_container_width=True)

            if st.session_state["ai_advice_analitik"]:
                st.markdown("---")
                st.subheader("Insight & Saran AI Hari Ini (Analitik Produk)")
                st.markdown(st.session_state["ai_advice_analitik"])

    # =========================================================================
    # TAB 3: SHOPEE OUT PLATFORM
    # =========================================================================
    with tab_out:
        st.header("Gabungan: Convert Dot/Comma ➔ Sort ➔ Filter")
        st.write("Upload 1 file Excel. Proses akan berjalan otomatis dan tersimpan terenkripsi di riwayat akun:")
        st.markdown(
            """
            * **File 1 (Converter)**: Seluruh sheet dari file asli ditukar titik & koma-nya.
            * **File 2 (Sort & Filter)**: Mengambil sheet **Performa Produk**, melakukan Sort, lalu difilter untuk nama produk Terjual & ATC. Dibuatkan juga Ringkasan Filter per Platform.
            """
        )

        uploaded = st.file_uploader("📂 Upload file Excel (.xlsx/.xls)", type=["xlsx", "xls"], key="gabung_uploader_shopee")
        if uploaded:
            if st.button("Proses Out Platform", key="btn_process_out_shopee"):
                data = read_uploaded_bytes(uploaded)
                base_name = uploaded.name.rsplit(".", 1)[0]

                try:
                    xls = pd.ExcelFile(BytesIO(data))

                    sheets_convert = {}
                    for sheet_name in xls.sheet_names:
                        df_c = pd.read_excel(xls, sheet_name=sheet_name, dtype=str)
                        df_c = swap_dot_comma_df(df_c)
                        sheets_convert[sheet_name] = df_c
                    excel_bytes_convert = to_excel_bytes_from_sheets(sheets_convert)

                    target_sheet_sort = "Performa Produk" if "Performa Produk" in xls.sheet_names else xls.sheet_names[0]
                    df_raw_sort = pd.read_excel(xls, sheet_name=target_sheet_sort)
                    req_sort = ["Channel", "Kode Produk"]
                    missing_sort = [c for c in req_sort if c not in df_raw_sort.columns]

                    if not missing_sort:
                        df_sorted = df_raw_sort.sort_values(by=["Channel", "Kode Produk"], ascending=[True, True])
                    else:
                        st.warning(f"⚠️ Kolom Sort tidak lengkap {missing_sort} di sheet '{target_sheet_sort}'. Menggunakan data tanpa sort.")
                        df_sorted = df_raw_sort.copy()

                    df_terjual = pd.DataFrame()
                    df_atc = pd.DataFrame()
                    df_ringkasan_terjual = pd.DataFrame()
                    df_ringkasan_atc = pd.DataFrame()

                    req_filter = ["Channel", "Produk", "Produk.1", "Produk Ditambahkan ke Keranjang"]
                    missing_filter = [c for c in req_filter if c not in df_sorted.columns]

                    if not missing_filter:
                        df_filter = df_sorted.copy()
                        df_filter["Produk.1"] = df_filter["Produk.1"].apply(parse_indonesian_number).fillna(0)
                        df_filter["Produk Ditambahkan ke Keranjang"] = (
                            df_filter["Produk Ditambahkan ke Keranjang"].apply(parse_indonesian_number).fillna(0)
                        )

                        df_terjual = (
                            df_filter[df_filter["Produk.1"] > 0][["Channel", "Produk"]]
                            .drop_duplicates()
                            .sort_values(by=["Channel", "Produk"])
                            .reset_index(drop=True)
                        )
                        df_atc = (
                            df_filter[df_filter["Produk Ditambahkan ke Keranjang"] > 0][["Channel", "Produk"]]
                            .drop_duplicates()
                            .sort_values(by=["Channel", "Produk"])
                            .reset_index(drop=True)
                        )

                        def generate_ringkasan(df_source):
                            res = {"Sales": [], "Traffic": [], "Instagram": []}
                            if not df_source.empty:
                                for _, r in df_source.iterrows():
                                    ch = str(r["Channel"]).lower()
                                    prod_short = short_nama_iklan(r["Produk"], max_words=2)
                                    if "sales" in ch:
                                        res["Sales"].append(prod_short)
                                    elif "traffic" in ch:
                                        res["Traffic"].append(prod_short)
                                    elif "ig" in ch or "instagram" in ch:
                                        res["Instagram"].append(prod_short)
                                    else:
                                        res["Sales"].append(prod_short)

                            final_dict = {}
                            for k in ["Sales", "Traffic", "Instagram"]:
                                unique_items = list(dict.fromkeys(res[k]))
                                final_dict[k] = " ".join([f"{n}," for n in unique_items]) if unique_items else ""
                            return pd.DataFrame([final_dict])

                        df_ringkasan_terjual = generate_ringkasan(df_terjual)
                        df_ringkasan_atc = generate_ringkasan(df_atc)
                    else:
                        st.warning(f"⚠️ Kolom Filter tidak lengkap {missing_filter}. Tahap Filter dilewati.")

                    sheets_sort_filter = {"1_Data_Sorted": df_sorted}
                    if not df_terjual.empty:
                        sheets_sort_filter["2_Produk_Terjual"] = df_terjual
                    if not df_atc.empty:
                        sheets_sort_filter["3_Nama_Produk_ATC"] = df_atc
                    if not df_ringkasan_terjual.empty:
                        sheets_sort_filter["4_Ringkasan_Terjual"] = df_ringkasan_terjual
                    if not df_ringkasan_atc.empty:
                        sheets_sort_filter["5_Ringkasan_ATC"] = df_ringkasan_atc

                    excel_bytes_sort_filter = to_excel_bytes_from_sheets(sheets_sort_filter)

                    all_channels = sorted(
                        list(
                            set(df_terjual["Channel"].unique() if not df_terjual.empty else [])
                            | set(df_atc["Channel"].unique() if not df_atc.empty else [])
                        )
                    )
                    ch_breakdown = []
                    for ch in all_channels:
                        cnt_t = int((df_terjual["Channel"] == ch).sum()) if not df_terjual.empty else 0
                        cnt_a = int((df_atc["Channel"] == ch).sum()) if not df_atc.empty else 0
                        ch_breakdown.append({"Channel": ch, "Produk Terjual": cnt_t, "Produk ATC": cnt_a})

                    top_ch = (
                        max(ch_breakdown, key=lambda x: x["Produk Terjual"])["Channel"]
                        if ch_breakdown
                        else "-"
                    )

                    out_payload = {
                        "base_name": base_name,
                        "excel_convert": excel_bytes_convert,
                        "excel_sort_filter": excel_bytes_sort_filter,
                        "df_sorted": df_sorted,
                        "summary": {
                            "total_terjual": len(df_terjual),
                            "total_atc": len(df_atc),
                            "top_channel": top_ch,
                        },
                        "channel_breakdown": ch_breakdown,
                        "ringkasan_terjual": df_ringkasan_terjual.to_dict(orient="records"),
                        "ringkasan_atc": df_ringkasan_atc.to_dict(orient="records"),
                    }
                    st.session_state["out_result"] = out_payload
                    save_history_entry(
                        current_user,
                        "shopee_out",
                        f"{uploaded.name} ({len(df_terjual)} terjual)",
                        out_payload,
                    )
                    st.toast("🔒 Hasil Out Platform tersimpan terenkripsi di riwayat!")

                except Exception as e:
                    st.error(f"❌ Terjadi error: {e}")

        if st.session_state["out_result"] is not None:
            out_res = st.session_state["out_result"]
            st.success("✅ Seluruh proses Out Platform selesai!")

            col1, col2, col3 = st.columns(3)
            with col1:
                st.download_button(
                    label="⬇️ Download Excel 1 (Dot/Comma)",
                    data=out_res["excel_convert"],
                    file_name=f"{out_res['base_name']}_converted.xlsx",
                    mime="application/vnd.openxmlformats-officedocument.spreadsheetml.sheet",
                    use_container_width=True,
                )
            with col2:
                st.download_button(
                    label="⬇️ Download Excel 2 (Sort & Filter)",
                    data=out_res["excel_sort_filter"],
                    file_name=f"{out_res['base_name']}_filtered.xlsx",
                    mime="application/vnd.openxmlformats-officedocument.spreadsheetml.sheet",
                    use_container_width=True,
                )
            with col3:
                if st.button("🤖 Minta Saran AI (Out Platform)", key="ai_btn_out", use_container_width=True):
                    with st.spinner("AI sedang menganalisis trafik luar platform..."):
                        payload = {
                            "shopee_out_platform": {
                                "summary": out_res["summary"],
                                "breakdown_per_channel": out_res["channel_breakdown"],
                                "produk_terjual_per_kategori": out_res["ringkasan_terjual"],
                                "produk_atc_per_kategori": out_res["ringkasan_atc"],
                            }
                        }
                        advice = generate_llm_daily_advice(
                            api_key=api_key,
                            model_name=model_name,
                            context_payload=payload,
                            extra_notes=extra_notes,
                            focus_area="Evaluasi Channel Eksternal (CPAS / IG / Traffic) Hari Ini",
                        )
                        st.session_state["ai_advice_out"] = advice
                        save_history_entry(current_user, "ai_out", f"AI Saran — {out_res['base_name']}", advice)

            st.markdown("---")
            render_out_visualizations(out_res)

            with st.expander("📋 Preview File 2 - Sorted Data (10 Baris Pertama)"):
                st.dataframe(out_res["df_sorted"].head(10), use_container_width=True)

            if st.session_state["ai_advice_out"]:
                st.markdown("---")
                st.subheader("🤖 Insight & Saran AI Hari Ini (Out Platform)")
                st.markdown(st.session_state["ai_advice_out"])

    # =========================================================================
    # TAB 4: AI DAILY ADVISOR (GABUNGAN SEMUA DATA HARI INI)
    # =========================================================================
    with tab_ai:
        st.header("🤖 AI Daily Advisor — Ringkasan & Saran Eksekusi Hari Ini")
        st.write(
            "Tab ini menggabungkan seluruh data yang sudah kamu proses hari ini (Shopee Ads, Analitik Produk, dan Out Platform) "
            "untuk menghasilkan briefing harian dan rekomendasi keputusan."
        )

        combined_payload = {}
        if st.session_state["ads_result"]:
            combined_payload["shopee_ads"] = {
                "summary": st.session_state["ads_result"]["summary"],
                "distribusi_status": st.session_state["ads_result"]["status_counts"],
                "top_winning_iklan": st.session_state["ads_result"]["top_winning_list"],
                "top_iklan_boncos": st.session_state["ads_result"]["top_boncos_list"],
            }
        if st.session_state["analitik_result"]:
            combined_payload["analitik_produk"] = {
                "summary": st.session_state["analitik_result"]["summary"],
                "top_10_produk": st.session_state["analitik_result"]["top_products"],
            }
        if st.session_state["out_result"]:
            combined_payload["shopee_out_platform"] = {
                "summary": st.session_state["out_result"]["summary"],
                "breakdown_per_channel": st.session_state["out_result"]["channel_breakdown"],
                "ringkasan_terjual": st.session_state["out_result"]["ringkasan_terjual"],
                "ringkasan_atc": st.session_state["out_result"]["ringkasan_atc"],
            }

        if not combined_payload:
            st.info(
                "Belum ada data yang diproses di sesi ini. Silakan proses file di tab **Shopee Ads**, "
                "**Analitik Produk**, **Shopee Out Platform**, atau muat ulang dari tab **🗂️ Riwayat Tersimpan**."
            )
        else:
            st.success(f"Siap menganalisis **{len(combined_payload)} sumber data** yang aktif saat ini!")

            focus_choice = st.selectbox(
                "Pilih Fokus Saran Hari Ini:",
                options=[
                    "Semua Data Hari Ini (Holistik: Iklan + Produk + Channel)",
                    "Fokus Efisiensi Budget & ROAS Iklan",
                    "Fokus Scale-Up Produk Winning & Konversi Toko",
                ],
            )

            if st.button("✨ Generate Ringkasan & Saran Hari Ini", type="primary", key="btn_generate_full_ai"):
                with st.spinner("AI sedang menyusun laporan & action plan hari ini..."):
                    advice = generate_llm_daily_advice(
                        api_key=api_key,
                        model_name=model_name,
                        context_payload=combined_payload,
                        extra_notes=extra_notes,
                        focus_area=focus_choice,
                    )
                    st.session_state["ai_advice_combined"] = advice
                    save_history_entry(current_user, "ai_combined", f"Briefing — {focus_choice[:45]}", advice)
                    st.toast("🔒 Briefing AI tersimpan terenkripsi di riwayat!")

            if st.session_state["ai_advice_combined"]:
                st.markdown("---")
                st.markdown(st.session_state["ai_advice_combined"])

                st.download_button(
                    label="Download Hasil Analisis AI (.md)",
                    data=st.session_state["ai_advice_combined"].encode("utf-8"),
                    file_name=f"shopee_daily_advice_{datetime.now().strftime('%Y%m%d')}.md",
                    mime="text/markdown",
                )

    # =========================================================================
    # TAB 5: RIWAYAT TERSIMPAN (TERENKRIPSI & INSTANT REUSE)
    # =========================================================================
    with tab_history:
        st.header("🗂️ Riwayat Data Terenkripsi (Gunakan Kembali Instan)")
        st.write(
            "Semua hasil olahan Excel, grafik, dan saran AI disimpan dalam bentuk terenkripsi khusus akunmu. "
            "Klik **⚡ Muat Instan** untuk langsung menampilkannya lagi di tab terkait tanpa upload ulang."
        )

        module_labels = {
            "shopee_ads": ("🟠 Shopee Ads", "ads_result"),
            "analitik_produk": ("📊 Analitik Produk", "analitik_result"),
            "shopee_out": ("🌐 Out Platform", "out_result"),
            "ai_ads": ("🤖 AI (Shopee Ads)", "ai_advice_ads"),
            "ai_analitik": ("🤖 AI (Analitik)", "ai_advice_analitik"),
            "ai_out": ("🤖 AI (Out Platform)", "ai_advice_out"),
            "ai_combined": ("🤖 AI (Briefing Gabungan)", "ai_advice_combined"),
        }

        history_rows = list_user_history(current_user, limit=40)
        if not history_rows:
            st.info("Belum ada riwayat tersimpan. Proses file di tab mana saja, lalu hasilnya otomatis muncul di sini.")
        else:
            for item in history_rows:
                mod_name, target_state = module_labels.get(item["module"], (item["module"], None))
                c_info, c_load, c_del = st.columns([4, 1.3, 0.9])
                with c_info:
                    st.markdown(f"**{mod_name}** — {item['label']}  \n`{item['created_at']}`")
                with c_load:
                    if target_state and st.button("⚡ Muat Instan", key=f"load_hist_{item['id']}", use_container_width=True):
                        try:
                            loaded = load_history_entry(current_user, item["id"])
                            if loaded:
                                _, restored_data = loaded
                                st.session_state[target_state] = restored_data
                                st.toast(f"✅ {mod_name} berhasil dimuat! Buka tab terkait untuk melihatnya.")
                                st.rerun()
                        except Exception as e:
                            st.error(f"Gagal mendekripsi riwayat: {e}")
                with c_del:
                    if st.button("🗑️ Hapus", key=f"del_hist_{item['id']}", use_container_width=True):
                        delete_history_entry(current_user, item["id"])
                        st.toast("Riwayat dihapus.")
                        st.rerun()
                st.divider()

    # =========================================================================
    # TAB 6: SHOPEE UTM LINK CLEANER
    # =========================================================================
    with tab_link:
        st.header("🛍️ Shopee UTM Link Cleaner")
        st.write("Aplikasi sederhana untuk mengubah link panjang Shopee menjadi link pendek yang rapi.")

        url_input = st.text_input(
            "Masukkan Link Shopee Panjang:",
            placeholder="https://shopee.co.id/Dress-Lebaran...",
            key="shopee_link_input",
        )

        if st.button("Bersihkan Link", key="clean_link_button"):
            if url_input:
                match = re.search(r"(?:-i\.|/product/)(\d+)[./](\d+)", url_input)

                if match:
                    shop_id = match.group(1)
                    item_id = match.group(2)
                    clean_url = f"https://shopee.co.id/product/{shop_id}/{item_id}"

                    st.success("Berhasil! Ini link baru kamu:")
                    st.code(clean_url, language="text")
                    st.markdown(f"[Klik di sini untuk membuka link produk]({clean_url})")
                else:
                    st.error("Link tidak valid atau format tidak dikenali. Pastikan link adalah link produk Shopee yang benar.")
            else:
                st.warning("Silakan masukkan link terlebih dahulu sebelum menekan tombol.")

    # =========================================================================
    # TAB 7: PANDUAN KHUSUS SHOPEE
    # =========================================================================
    with tab_panduan:
        st.header("📖 Panduan Penggunaan Tools Shopee, Visualisasi & AI Advisor")
        st.markdown(
            """
            **1. Akun & Penyimpanan Terenkripsi**
            * Daftar akun sekali, lalu seluruh hasil olahan laporan, preferensi, dan analisis AI disimpan otomatis dalam bentuk terenkripsi di database lokal.
            * Saat login kembali, data terakhir setiap modul otomatis pulih secara instan, dan riwayat lama bisa dimuat ulang lewat tab **🗂️ Riwayat Tersimpan**.

            **2. Shopee Ads (CSV to Excel + Visualisasi)**
            * **Fungsi:** Merapikan data mentah iklan Shopee, memberi *highlight* warna ROAS, menampilkan grafik komposisi status iklan & perbandingan Biaya vs GMV.
            * **Format File:** File mentah `.csv` dari Shopee Ads (mendukung format angka Indonesia maupun internasional).

            **3. Analitik Produk (Rapikan Variasi + Visualisasi)**
            * **Fungsi:** Menggabungkan baris variasi produk menjadi satu total penjualan, menghitung konversi, membuat grafik Top 10 Produk, dan ekspor ke Excel berformat rapi.
            * **Format File:** Excel (`.xlsx`) atau CSV dari analitik produk Shopee (wajib ada kolom **Kode Produk** dan **Nama Variasi**).

            **4. Shopee Out Platform**
            * **Fungsi:** Menukar titik & koma pada angka, mengurutkan data per channel, memfilter produk terjual/ATC, dan menampilkan grafik perbandingan channel.
            * **Format File:** Excel (`.xlsx` / `.xls`) hasil *export* performa produk Shopee dengan sheet **Performa Produk**.

            **5. AI Daily Advisor (LLM)**
            * **Cara Pakai:** Pasang `GEMINI_API_KEY` di `st.secrets` server atau masukkan **Gemini API Key** pribadi di sidebar (bisa disimpan terenkripsi ke akunmu). Setelah memproses data, klik **Minta Saran AI** atau buka tab **AI Daily Advisor**.
            """
        )


if __name__ == "__main__":
    main()

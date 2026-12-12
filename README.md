# Ads-Analytics-Dashboard-Application-ADSA-
<img width="1920" height="1080" alt="Screenshot 2026-12-11 001908" src="https://github.com/user-attachments/assets/c26dd328-b261-4cf1-95df-45a7fdf88c4f" />

# Shopee & CPAS — Analytics, Visualisasi & AI Daily Advisor

Aplikasi web berbasis **Streamlit** untuk mengolah laporan Shopee Ads, Analitik Produk, dan Shopee Out Platform secara otomatis menjadi file Excel yang rapi, lengkap dengan visualisasi interaktif, **AI Daily Advisor** (berbasis Google Gemini API), serta sistem akun dengan penyimpanan riwayat terenkripsi.

## Fitur Utama

1. **Akun & Penyimpanan Terenkripsi (SQLite)**
   - Registrasi dan login dengan *password hashing* **PBKDF2-HMAC-SHA256** (200.000 iterasi) serta dukungan *server pepper* opsional.
   - Seluruh hasil olahan laporan, preferensi pengguna, API key pribadi, dan hasil analisis AI dienkripsi per akun menggunakan **Fernet (AES-CBC + HMAC)** melalui `cryptography` (dengan *fallback* Encrypt-then-MAC).
   - Pemulihan *workspace* otomatis saat login dan tab **Riwayat Tersimpan** untuk memuat ulang data secara instan tanpa upload ulang.

2. **Shopee Ads (CSV to Excel & Visualisasi)**
   - Mendukung format angka Indonesia maupun internasional secara otomatis.
   - Pengecualian otomatis baris agregat (`Grup`/`Total`) dari kalkulasi KPI agar tidak terhitung ganda.
   - Klasifikasi otomatis performa ROAS (**Hijau**, **Kuning**, **Merah**, **Biru**), deteksi iklan boncos (0 penjualan), dan penjualan organik (0 biaya) dengan *threshold* KPI yang dapat diatur.
   - Ekspor Excel multi-sheet berwarna (`DATA_IKLAN`, `RINGKASAN_IKLAN`, `>XK_TANPA_KONVERSI`, `SALES_0_BIAYA`) beserta grafik distribusi status dan Top 10 GMV vs Biaya.
   - Dilengkapi mode **Data Contoh (Demo)** untuk uji coba cepat.

3. **Analitik Produk (Rapikan Variasi & Visualisasi)**
   - Menggabungkan baris variasi produk dari file `.xlsx`/`.csv`, menghitung ulang rasio konversi, mengurutkan berdasarkan Penjualan Siap Dikirim, dan menambahkan baris *Grand Total*.
   - Ekspor ke `.xlsx` dengan *merge cell* otomatis, *highlight* warna, dropdown validasi, format Rupiah, serta ekspor `.csv`.
   - Visualisasi Top 10 Produk berdasarkan omzet serta perbandingan Kunjungan vs Pembeli Siap Kirim.

4. **Shopee Out Platform**
   - **File 1 (Converter)**: Menukar titik dan koma di seluruh *sheet* Excel.
   - **File 2 (Sort & Filter)**: Mengurutkan dan memfilter *sheet* `Performa Produk` untuk produk Terjual dan ATC beserta ringkasan per platform (*Sales*, *Traffic*, *Instagram*).
   - Grafik perbandingan jumlah produk unik Terjual vs ATC per channel.

5. **AI Daily Advisor (Gemini API)**
   - Terintegrasi dengan model `gemini-2.5-flash` dan `gemini-2.5-pro`.
   - Menganalisis performa per modul atau menggabungkan seluruh data harian menjadi *briefing* eksekutif, temuan kebocoran budget, dan *action plan* prioritas yang dapat diunduh sebagai file `.md`.

6. **Shopee UTM Link Cleaner**
   - Mengubah URL produk Shopee yang panjang menjadi format ringkas `https://shopee.co.id/product/{shop_id}/{item_id}`.

## Teknologi yang Digunakan

- **Frontend & App Framework**: [Streamlit](https://streamlit.io/)
- **Data Processing**: Pandas, OpenPyXL
- **Visualisasi**: Altair
- **Keamanan & Database**: SQLite3, Cryptography (Fernet), PBKDF2-HMAC-SHA256
- **AI Engine**: Google Gemini API (`requests`)

## Cara Menjalankan Secara Lokal

### 1. Clone Repositori
```bash
git clone [https://github.com/username-kamu/nama-repo-kamu.git](https://github.com/username-kamu/nama-repo-kamu.git)
cd nama-repo-kamu
```

### 2. Buat & Aktifkan Virtual Environment (Disarankan)
```bash
python -m venv .venv

# Windows
.venv\Scripts\activate

# macOS / Linux
source .venv/bin/activate
```

### 3. Install Dependensi
```bash
pip install -r requirements.txt
```

### 4. Konfigurasi Secrets / Environment Variable (Opsional)
Tambahkan API Key Gemini dan *secret pepper* di file `.streamlit/secrets.toml`:

```toml
GEMINI_API_KEY = "AIzaSy..."
APP_SECRET_PEPPER = "string-rahasia-acak-panjang"
```

Atau melalui *environment variable*:
- `GEMINI_API_KEY`: API Key server untuk AI Daily Advisor (pengguna juga tetap dapat memasukkan API Key pribadi langsung dari sidebar aplikasi).
- `APP_SECRET_PEPPER`: *Pepper* tambahan untuk memperkuat derivasi kunci enkripsi.
- `SHOPEE_APP_DB_PATH`: Lokasi file database SQLite (default: `shopee_app_secure.db`).

### 5. Jalankan Aplikasi
```bash
streamlit run capston.py
```

Aplikasi akan terbuka otomatis di browser pada alamat `http://localhost:8501`.

## Deploy ke Streamlit Community Cloud

1. Push seluruh file proyek ke repositori GitHub (pastikan `.streamlit/secrets.toml` dan `*.db` tidak ikut ter-upload).
2. Buka [share.streamlit.io](https://share.streamlit.io/) dan pilih **New app**.
3. Pilih repositori, branch, dan isi **Main file path** dengan `capston.py`.
4. Pada menu **Advanced settings -> Secrets**, masukkan `GEMINI_API_KEY` dan `APP_SECRET_PEPPER` jika diperlukan.
5. Klik **Deploy**.

> **Catatan Penyimpanan di Cloud:** Karena aplikasi menggunakan SQLite lokal (`shopee_app_secure.db`), penyimpanan file di Streamlit Community Cloud bersifat sementara (*ephemeral*) dan dapat ter-reset saat aplikasi di-*restart* atau di-*redeploy*.


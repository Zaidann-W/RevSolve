# RevSolve

[![Python 3.11+](https://img.shields.io/badge/Python-3.11%2B-3776AB?logo=python&logoColor=white)](https://www.python.org/)
[![Version 0.1.0](https://img.shields.io/badge/version-0.1.0-blue)](https://github.com/Zaidann-W/RevSolve/releases)
[![License MIT](https://img.shields.io/badge/license-MIT-green)](LICENSE)

**RevSolve adalah CLI Python untuk triage biner statis dan reverse engineering/CTF.**
Tool ini mendeteksi format dari magic bytes, membaca metadata ELF/PE/Mach-O, menghitung SHA-256
dan entropi, lalu membuat laporan teks atau JSON. File yang dianalisis **tidak pernah dijalankan**
dan tool ini **tidak memakai jaringan** saat triage.

## Download & install cepat

Cukup butuh **Python 3.11+**. Tidak perlu Git.

1. Klik **[Download ZIP](https://github.com/Zaidann-W/RevSolve/archive/refs/heads/main.zip)**.
2. Ekstrak ZIP, lalu buka foldernya.
3. Windows: jalankan `install.cmd` (atau klik dua kali).
   Linux/macOS: jalankan `sh install.sh`.
4. Jalankan RevSolve:
   - Windows: `.\revsolve.cmd --help`
   - Linux/macOS: `./revsolve.sh --help`

Installer membuat virtual environment `.venv` dan memasang RevSolve beserta LIEF. Tidak ada
perubahan pada Python global.

Atau lewat Git:

```powershell
git clone https://github.com/Zaidann-W/RevSolve.git
cd RevSolve
.\install.cmd
.\revsolve.cmd doctor
```

RevSolve v0.1 **tidak pernah menjalankan file yang dianalisis**. Semua operasi triage bersifat
statis dan tidak menggunakan jaringan.

## Status v0.1

Yang sudah tersedia:

- Deteksi format dari header berukuran terbatas (maksimal 4096 byte).
- Parsing metadata pasif untuk ELF 32/64-bit, PE32/PE32+, Mach-O 32/64-bit, dan
  Mach-O Universal (Fat) melalui LIEF 1.x.
- Identifikasi berbasis tanda tangan untuk Java Class, DEX, OAT, dan WebAssembly.
- Model data terstandarisasi: `BinaryArtifact`, `EngineCapability`, `AnalysisResult`, `Finding`,
  dan `ProtectionResult`, beserta status eksplisit `Enabled`, `Disabled`, `Unknown`,
  `Unsupported`, dan `Inconclusive`.
- Registry engine berbasis kapabilitas. Engine hanya dipilih jika terpasang, mendeklarasikan
  operasi dan format yang didukung, serta kompatibel dengan arsitektur bila diketahui.
- Triage statis: deteksi format, SHA-256 streaming, entropi byte, metadata format, status parser,
  peringatan, batasan, dan saran langkah berikutnya.
- Laporan JSON dengan `schema_version` `"0.1"` dan opsi `--output/-o`.
- Probes instalasi untuk Ghidra, Rizin, Capstone, angr, dan GDB. Probes ini hanya melaporkan
  status terpasang; adapter analisisnya belum diimplementasikan di v0.1.
- `revsolve doctor` untuk memeriksa dependensi, engine, dan dukungan format.

Yang belum tersedia di v0.1:

- Parsing metadata Java Class, DEX, OAT, dan WebAssembly (hanya identifikasi).
- Dukungan raw binary, firmware, atau memory dump.
- Strings, simbol, disassembly, decompilation, analisis dinamik, dan eksekusi simbolik.
- Adapter Ghidra, Rizin, Capstone, angr, dan GDB.
- Perintah placeholder untuk fitur yang belum ada.

Lihat [docs/supported-formats.md](docs/supported-formats.md) untuk matriks dukungan lengkap.

## Prasyarat

- Python 3.11 atau lebih baru (proyek ini diuji dengan Python 3.14.5).
- Git (opsional, untuk kontrol versi).
- Tidak ada dependensi sistem tambahan untuk fitur inti.

## Instalasi manual

Installer cepat di atas menjalankan langkah ini secara otomatis.

### Pengguna

```bash
python -m venv .venv
# Windows PowerShell: .venv\Scripts\Activate.ps1
# Windows cmd:        .venv\Scripts\activate.bat
# Linux/macOS:        source .venv/bin/activate

python -m pip install --upgrade pip
python -m pip install -e ".[analysis]"
```

Ekstra `analysis` memasang LIEF. Tanpa LIEF, perintah tetap berjalan, tetapi parsing metadata
ELF/PE/Mach-O dilaporkan sebagai `Unavailable`.

### Pengembangan

```bash
python -m pip install -e ".[dev]"
```

Ekstra `dev` memasang Typer, Rich, Pydantic, LIEF, pytest, Ruff, dan mypy.

### Inti saja

```bash
python -m pip install -e .
```

Instalasi inti tanpa LIEF tetap dapat melakukan deteksi format dan menampilkan laporan dengan
status parser `Unavailable`.

Setelah instalasi, perintah `revsolve` tersedia di virtual environment. Alternatif tanpa skrip
konsol: `python -m revsolve ...`.

## Perintah yang tersedia

| Perintah | Fungsi |
| --- | --- |
| `revsolve --help` | Menampilkan bantuan dan daftar perintah. |
| `revsolve --version` | Menampilkan versi RevSolve. |
| `revsolve list [--json] [-o FILE]` | Menampilkan format yang dikenal beserta tingkat dukungan v0.1. |
| `revsolve detect FILE [--json] [-o FILE]` | Mengidentifikasi format dari tanda tangan header saja. |
| `revsolve triage FILE [--json] [-o FILE]` | Triage statis lengkap: format, hash, entropi, metadata, dan status parser. |
| `revsolve doctor [--json] [-o FILE]` | Memeriksa lingkungan, paket Python, engine, dan dukungan format. |

Perintah singkat adalah antarmuka utama. Bentuk lama `revsolve formats list` dan
`revsolve formats detect FILE` tetap diterima sebagai alias tersembunyi.

Opsi global:

- `--verbose`, `-v`: mengaktifkan log debug ke `stderr`.
- `--json`: mencetak laporan JSON murni ke `stdout` (tersedia pada setiap subperintah).
- `--output FILE`, `-o FILE`: menulis laporan JSON ke file. Direktori induk dibuat otomatis.

Kode keluar:

| Kode | Arti |
| --- | --- |
| `0` | Perintah selesai, termasuk saat file tidak dikenali atau parser mengembalikan status `Failed`/`Partial`/`Skipped` yang tercatat di laporan. |
| `1` | Gagal menulis laporan output. |
| `2` | Input tidak valid (path tidak ada, direktori, tidak dapat dibaca) atau konfigurasi lingkungan tidak valid. |

## Contoh penggunaan

```bash
# Bantuan dan versi
revsolve --help
revsolve --version

# Daftar format yang didukung
revsolve list
revsolve list --json

# Deteksi tanda tangan format
revsolve detect tests/fixtures/elf/sample_elf64_x86_64
revsolve detect tests/fixtures/pe/sample_pe32plus_x64.exe --json

# Triage statis
revsolve triage tests/fixtures/elf/sample_elf64_x86_64
revsolve triage tests/fixtures/pe/sample_pe32plus_x64.exe --json
revsolve triage tests/fixtures/macho/sample_universal --json --output triage.json

# Diagnostik lingkungan
revsolve doctor
revsolve doctor --json --output doctor.json
```

Contoh output JSON triage (dipotong):

```json
{
  "schema_version": "0.1",
  "generated_at": "2026-12-18T00:00:00Z",
  "artifact": {
    "file_name": "sample_elf64_x86_64",
    "detected_format": "ELF",
    "architecture": "x86_64",
    "bitness": 64,
    "endianness": "Little Endian",
    "platform": "Unix (System V ABI)",
    "file_type": "Executable",
    "parser_status": "Parsed",
    "parser_engine": "lief",
    "sha256": "..."
  },
  "execution_performed": false,
  "network_access_performed": false
}
```

Jika terjadi kesalahan dengan `--json`, `stdout` dibiarkan kosong dan `stderr` berisi objek JSON:

```json
{
  "error": {
    "type": "InputPathError",
    "message": "File not found: ./missing.bin",
    "hint": "Check the path and pass an existing local file."
  }
}
```

## Dukungan format

| Format | Tanda tangan | Dukungan v0.1 | Parser | Catatan |
| --- | --- | --- | --- | --- |
| ELF 32/64-bit | `7F 45 4C 46` | Metadata parsing | LIEF | Class, data encoding, machine, tipe file, entry point, platform/OS ABI, seksi, segmen, simbol impor/ekspor, library, interpreter. |
| PE32 / PE32+ | `4D 5A` + `PE\0\0` pada offset `e_lfanew` | Metadata parsing | LIEF | Machine, PE type, subsystem, entry point/RVA, image base, DLL, jumlah impor/ekspor/seksi, resource, signature, TLS, relokasi. |
| Mach-O 32/64-bit | `FE ED FA CE` / `CE FA ED FE` / `FE ED FA CF` / `CF FA ED FE` | Metadata parsing | LIEF | CPU type, 32/64-bit, endianness, tipe file, platform build version, entry point, seksi, segmen, dylib, impor/ekspor. |
| Mach-O Universal (Fat) | `CA FE BA BE` / `BE BA FE CA` | Metadata parsing | LIEF | Jumlah slice, arsitektur, bitness, endianness, tipe file, dan entry point per slice. Arsitektur utama `unknown` bila slice berbeda. |
| Java Class | `CA FE BA BE` + versi class | Identifikasi saja | - | Versi major 45-100 dikenali. Parsing metadata belum tersedia. |
| DEX | `64 65 78 0A` + versi | Identifikasi saja | - | Parsing metadata belum tersedia. |
| OAT | `6F 61 74 0A` | Identifikasi saja | - | Parsing metadata belum tersedia. |
| WebAssembly | `00 61 73 6D` + versi | Identifikasi saja | - | Parsing metadata belum tersedia. |
| Raw binary / firmware / memory dump | Tidak ada magic tetap | Tidak didukung | - | Konfigurasi format dan arsitektur eksplisit direncanakan untuk milestone berikutnya. |

Catatan penting:

- `Unknown` dapat berarti file kosong, tanda tangan tidak dikenal, atau header ambigu. Contoh:
  file 4 byte `CA FE BA BE` tidak cukup untuk membedakan Java Class dan Mach-O Universal,
  sehingga dilaporkan `Unknown` tanpa menebak.
- Status `Partial` berarti parser hanya dapat membaca sebagian metadata. Field yang tidak
  terverifikasi dilaporkan sebagai `unknown`, `Unknown`, atau `null`, bukan ditebak.
- Status `Failed` berarti LIEF tidak dapat membuat objek biner dari file tersebut. Ini adalah
  hasil laporan yang valid dan bukan kegagalan perintah.
- Entropi byte dihitung untuk seluruh file dan bersifat informasional; nilai tinggi tidak
  membuktikan packing atau enkripsi.

Detail aturan deteksi dan metadata ada di [docs/supported-formats.md](docs/supported-formats.md).

## Arsitektur singkat

```text
CLI (Typer + Rich)
        |
        v
Orchestrator (core)  <---->  EngineRegistry (kapabilitas)
        |                              |
        v                              v
Formats (detector, registry)    Adapters (LIEF, probes eksternal)
        |
        v
Utils (filesystem, hashing, bounded subprocess)
```

- `core/` berisi model, error, konfigurasi, kontrak adapter, registry, dan orkestrasi.
- `formats/` memisahkan identifikasi tanda tangan dari parsing metadata.
- `adapters/` berisi implementasi konkret per engine. LIEF adalah satu-satunya adapter metadata
  yang diimplementasikan di v0.1.
- `bootstrap.py` adalah *composition root* yang merangkai adapter ke registry.
- `cli/` hanya menangani argumen dan presentasi; logika ada di orkestrator.
- `reporting/` menangani serialisasi JSON.

Penjelasan lengkap: [docs/architecture.md](docs/architecture.md).

## Engine dan kapabilitas

| Engine | Deteksi instalasi | Kapabilitas v0.1 | Dipilih untuk analisis? |
| --- | --- | --- | --- |
| LIEF | Paket Python `lief` | Parsing metadata ELF, PE, Mach-O, Mach-O Universal | Ya, untuk format tersebut. |
| Ghidra | `GHIDRA_INSTALL_DIR`/`GHIDRA_HOME` atau `analyzeHeadless` di `PATH` | Tidak ada | Tidak. |
| Rizin | `rizin` di `PATH` | Tidak ada | Tidak. |
| Capstone | Paket Python `capstone` | Tidak ada | Tidak. |
| angr | Paket Python `angr` | Tidak ada | Tidak. |
| GDB | `gdb` di `PATH` | Tidak ada | Tidak. |

Engine eksternal dilaporkan jujur sebagai terpasang atau tidak, tetapi tidak pernah dipilih
karena `capabilities` kosong. Probes hanya menjalankan perintah versi milik alat tepercaya
dengan daftar argumen tanpa shell, batas waktu, dan output terbatas. File sampel pengguna tidak
pernah dijalankan atau diteruskan ke alat tersebut.

Detail: [docs/engines.md](docs/engines.md).

## Variabel lingkungan

| Variabel | Default | Fungsi |
| --- | --- | --- |
| `REVSOLVE_MAX_PARSE_BYTES` | `268435456` (256 MiB) | Batas ukuran file untuk parsing metadata LIEF. File yang lebih besar menghasilkan status `Skipped`. Harus bilangan bulat positif. |
| `REVSOLVE_TOOL_TIMEOUT_SECONDS` | `5.0` | Batas waktu probes eksternal. Harus angka positif yang terbatas. |
| `REVSOLVE_MAX_TOOL_OUTPUT_BYTES` | `65536` | Batas byte yang dibaca dari output setiap probe eksternal. Harus bilangan bulat positif. |
| `REVSOLVE_LOG_LEVEL` | `WARNING` | Level log ke `stderr` (`DEBUG`, `INFO`, `WARNING`, `ERROR`, `CRITICAL`). Nilai tidak dikenal kembali ke `WARNING`. |

## Keamanan dan etika

- File yang dianalisis tidak pernah dieksekusi oleh RevSolve.
- Tidak ada akses jaringan selama deteksi, triage, maupun doctor.
- Proses eksternal hanya untuk perintah versi alat tepercaya, menggunakan `subprocess.Popen`
  tanpa `shell=True`, dengan timeout, argumen eksplisit, dan output dibatasi.
- Path input divalidasi; file kosong, terpotong, rusak, atau path tidak valid ditangani tanpa
  crash.
- Gunakan RevSolve hanya untuk biner yang Anda miliki atau yang diizinkan untuk dianalisis.

## Pengujian dan kualitas

```bash
python -m pytest
python -m ruff check src tests
python -m ruff format --check src tests
python -m mypy
```

Fixture biner sintetis di `tests/fixtures/` dapat dibangun ulang dengan:

```bash
python tests/fixtures/generate_fixtures.py
```

Status pengujian pada lingkungan pengembangan (Python 3.14.5, LIEF 1.0.0): 206 test lulus,
Ruff bersih, dan mypy bersih untuk 31 file sumber.

## Dokumentasi

- [docs/architecture.md](docs/architecture.md) - arsitektur, alur data, model, dan batas keamanan.
- [docs/supported-formats.md](docs/supported-formats.md) - matriks format, aturan deteksi, dan metadata.
- [docs/engines.md](docs/engines.md) - adapter LIEF, probes eksternal, dan aturan integrasi engine.
- [docs/development.md](docs/development.md) - setup pengembangan, pengujian, dan panduan kontribusi.

## Lisensi

MIT. Lihat [LICENSE](LICENSE).

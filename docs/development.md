# Panduan Pengembangan RevSolve

Dokumen ini menjelaskan cara menyiapkan lingkungan pengembangan, menjalankan pemeriksaan
kualitas, memahami test, dan menambah fitur dengan aman.

## Lingkungan yang didukung

- Python 3.11 atau lebih baru.
- Windows, Linux, atau macOS.
- LIEF 1.x untuk pengujian adapter metadata (termasuk dalam ekstra `dev`).
- Tidak ada server, database, atau layanan eksternal yang dibutuhkan.

## Menyiapkan lingkungan

```bash
python -m venv .venv
# Windows PowerShell: .venv\Scripts\Activate.ps1
# Windows cmd:        .venv\Scripts\activate.bat
# Linux/macOS:        source .venv/bin/activate

python -m pip install --upgrade pip
python -m pip install -e ".[dev]"
```

Jika perintah `python` tidak tersedia di Windows, buat virtual environment dengan `py`:

```powershell
py -3.14 -m venv .venv
.\.venv\Scripts\python.exe -m pip install -e ".[dev]"
```

Untuk memeriksa instalasi:

```bash
revsolve --version
revsolve doctor
```

## Struktur repositori

```text
.
|-- pyproject.toml
|-- README.md
|-- LICENSE
|-- docs/
|   |-- architecture.md
|   |-- supported-formats.md
|   |-- engines.md
|   `-- development.md
|-- src/revsolve/
|   |-- __init__.py
|   |-- __main__.py
|   |-- main.py
|   |-- bootstrap.py
|   |-- core/
|   |   |-- capabilities.py
|   |   |-- config.py
|   |   |-- errors.py
|   |   |-- models.py
|   |   |-- orchestrator.py
|   |   `-- registry.py
|   |-- formats/
|   |   |-- detector.py
|   |   `-- registry.py
|   |-- adapters/
|   |   |-- external.py
|   |   `-- lief/
|   |       `-- adapter.py
|   |-- reporting/
|   |   `-- json.py
|   |-- utils/
|   |   |-- filesystem.py
|   |   |-- hashing.py
|   |   `-- subprocess.py
|   `-- cli/
|       |-- app.py
|       |-- render.py
|       `-- commands/
|           |-- doctor.py
|           |-- formats.py
|           `-- triage.py
`-- tests/
    |-- conftest.py
    |-- test_*.py
    `-- fixtures/
        |-- generate_fixtures.py
        `-- ...
```

## Menjalankan test dan pemeriksaan kualitas

```bash
python -m pytest
python -m ruff check src tests
python -m ruff format --check src tests
python -m mypy
```

Untuk memperbaiki format otomatis:

```bash
python -m ruff format src tests
```

Konfigurasi alat ada di `pyproject.toml`:

- pytest: `testpaths = ["tests"]`, `addopts = "-q"`.
- Ruff: line length 100, target Python 3.11, aturan `E`, `F`, `I`, `UP`, `B`, `SIM`, `C4`,
  `PTH`, `RUF`.
- mypy: memeriksa `src/revsolve`, `check_untyped_defs`, `disallow_untyped_defs`,
  `no_implicit_optional`, `warn_redundant_casts`, `warn_unused_ignores`.

## Fixture biner

Fixture di `tests/fixtures/` adalah file sintetis kecil yang dibangun dengan Python standar
tanpa mengambil biner eksternal. Fixture ini cukup valid untuk header dan parser metadata,
tetapi bukan program yang dapat dijalankan.

Bangun ulang fixture kapan pun:

```bash
python tests/fixtures/generate_fixtures.py
```

Daftar fixture utama:

| Path | Isi |
| --- | --- |
| `elf/sample_elf64_x86_64` | ELF64 little-endian x86_64, executable. |
| `elf/sample_elf32_x86` | ELF32 little-endian x86, executable. |
| `elf/sample_elf32_mips_be` | ELF32 big-endian MIPS, executable. |
| `elf/truncated_elf` | Hanya magic ELF 4 byte. |
| `elf/malformed_elf_header` | Header ELF dengan field tidak valid. |
| `pe/sample_pe32plus_x64.exe` | PE32+ x86_64, subsystem console. |
| `pe/sample_pe32_x86.exe` | PE32 x86, subsystem GUI. |
| `pe/malformed_pe` | MZ + signature PE tetapi header rusak. |
| `macho/sample_macho64_x86_64` | Mach-O 64-bit x86_64. |
| `macho/sample_macho64_arm64` | Mach-O 64-bit arm64. |
| `macho/sample_macho32_x86` | Mach-O 32-bit x86. |
| `macho/sample_universal` | Mach-O Universal dengan slice x86_64 dan arm64. |
| `macho/truncated_macho` | Hanya magic Mach-O 4 byte. |
| `wasm/sample.wasm` | WebAssembly versi 1. |
| `bytecode/Sample.class` | Java Class versi 52. |
| `bytecode/classes.dex` | DEX versi 035. |
| `bytecode/sample.oat` | OAT versi 064. |
| `unknown/random.bin` | Data acak tanpa tanda tangan. |
| `unknown/empty.bin` | File kosong. |
| `unknown/ambiguous_cafebabe.bin` | Empat byte `CA FE BA BE` yang ambigu. |
| `unknown/mz_only.bin` | Hanya prefix `MZ` tanpa signature PE. |

Jangan menambahkan biner nyata dari pihak ketiga tanpa alasan lisensi yang jelas.

## Cakupan test

Test dibagi per tanggung jawab:

- `test_models.py`: validasi model, enum status, batas confidence, field terlarang.
- `test_config.py`: default, override lingkungan, nilai tidak valid, logging.
- `test_detector.py`: aturan magic bytes, ambiguitas `CAFEBABE`, PE window, file kosong,
  file terpotong, dan fixture.
- `test_lief_adapter.py`: metadata ELF/PE/Mach-O/Fat, kasus `Partial`/`Failed`/`Skipped`,
  simulasi LIEF tidak tersedia, verifikasi tipe objek.
- `test_registry.py`: aturan kapabilitas, engine tanpa kapabilitas tidak dipilih, salinan
  state, validasi nama adapter.
- `test_orchestrator.py`: laporan format, triage, format identifikasi saja, file rusak,
  batas ukuran, LIEF tidak tersedia, bukti file pengguna tidak dieksekusi, doctor, JSON.
- `test_external.py`: probe Ghidra/Rizin/Capstone/angr/GDB, versi, kegagalan probe, jaminan
  `capabilities=[]`.
- `test_hashing.py`, `test_filesystem.py`, `test_subprocess.py`: hashing streaming, entropi,
  validasi path, penulisan output, timeout, output terbatas, tanpa shell.
- `test_cli.py`: help, version, subperintah, output teks/JSON, file output, error path,
  konfigurasi tidak valid, exit code.

Test LIEF di-skip otomatis jika LIEF tidak terpasang, sehingga suite inti tetap dapat berjalan
pada instalasi tanpa ekstra `analysis`. Namun lingkungan pengembangan resmi memasang ekstra
`dev` yang mencakup LIEF.

## Konvensi kode

- Kode, nama identifier, docstring, komentar, dan nama commit dalam bahasa Inggris.
- Dokumentasi pengguna (`README.md`, `docs/`) dalam bahasa Indonesia.
- Gunakan type hint lengkap; mypy harus bersih.
- Jangan mengimpor adapter konkret di `core/` atau `formats/`.
- Jangan memakai `shell=True` untuk proses apa pun.
- Jangan mengeksekusi file yang dianalisis.
- Jangan menambahkan command placeholder untuk fitur yang belum diimplementasikan.
- Pesan error harus menjelaskan masalah dan, bila relevan, memberi saran perbaikan.
- Field yang tidak diketahui tidak boleh diisi dengan nilai tebakan.

## Menambah format baru

1. Tambahkan nilai `BinaryFormat` bila diperlukan di `core/models.py`.
2. Tambahkan aturan tanda tangan di `formats/detector.py` beserta evidence yang jelas.
   Untuk magic yang berbagi prefix, buat aturan disambiguasi konservatif dan uji kasus ambigu.
3. Tambahkan deskripsi di `formats/registry.py` dengan tingkat dukungan yang benar.
4. Jika format hanya diidentifikasi, gunakan `SupportLevel.IDENTIFICATION`; jangan memanggil
   parser.
5. Jika format di-parse, tambahkan adapter yang mengembalikan `ParsedMetadata` dan daftarkan
   di `bootstrap.py`.
6. Tambahkan fixture sintetis, test detektor, test metadata, test triage, dan test CLI.
7. Perbarui `docs/supported-formats.md`, `README.md`, dan `docs/engines.md` bila relevan.

## Menambah engine baru

Lihat bagian "Aturan menambahkan engine atau adapter baru" di [engines.md](engines.md).
Ringkasnya:

- Implementasikan kontrak di `core/capabilities.py`.
- Daftarkan kapabilitas hanya untuk operasi yang benar-benar ada.
- Tangani engine tidak tersedia tanpa exception.
- Gunakan `utils/subprocess.run_tool()` untuk alat eksternal.
- Daftarkan di `bootstrap.py`.
- Tambahkan test engine tersedia, tidak tersedia, format tidak didukung, dan bukti engine
  tanpa kapabilitas tidak dipilih.

## Menambah perintah CLI

- Tambahkan command di `cli/commands/` dan daftarkan di `cli/app.py`.
- Logika bisnis harus berada di `core/orchestrator.py` atau modul domain, bukan di callback CLI.
- Tangani `RevSolveError` dengan `render_error(..., json_output=json_output)` agar exit code dan
  format error konsisten.
- Dukung `--json` dan `--output/-o` bila perintah menghasilkan laporan.
- Tambahkan test `CliRunner` untuk jalur sukses, error input, error output, dan JSON.

## Variabel lingkungan saat pengembangan

| Variabel | Kegunaan praktis |
| --- | --- |
| `REVSOLVE_MAX_PARSE_BYTES` | Mensimulasikan batas ukuran kecil dalam test atau menaikkan batas untuk file besar yang tepercaya. |
| `REVSOLVE_TOOL_TIMEOUT_SECONDS` | Mempercepat atau memperlambat probe versi alat eksternal. |
| `REVSOLVE_MAX_TOOL_OUTPUT_BYTES` | Menguji pemotongan output alat eksternal. |
| `REVSOLVE_LOG_LEVEL` | Menampilkan log debug tanpa mengubah `stdout` JSON; log selalu ke `stderr`. |

Contoh menjalankan test dengan batas ukuran kecil secara manual:

```powershell
$env:REVSOLVE_MAX_PARSE_BYTES = "8"
revsolve triage tests/fixtures/elf/sample_elf64_x86_64 --json
```

## Checklist sebelum perubahan dianggap selesai

- [ ] `python -m pytest` lulus.
- [ ] `python -m ruff check src tests` bersih.
- [ ] `python -m ruff format --check src tests` bersih.
- [ ] `python -m mypy` bersih.
- [ ] `revsolve --help`, `list`, `detect`, `triage`, dan `doctor` berjalan.
- [ ] Tidak ada command placeholder atau klaim kapabilitas yang belum diimplementasikan.
- [ ] Dokumentasi diperbarui bila perilaku, format, atau engine berubah.

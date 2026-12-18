# Arsitektur RevSolve v0.1

Dokumen ini menjelaskan struktur internal RevSolve v0.1, alasan pemisahan modul, dan batas
keamanan yang harus dipertahankan saat proyek berkembang.

## Tujuan v0.1

RevSolve v0.1 adalah fondasi yang dapat diuji untuk triage biner statis:

1. Mengenali format file dari tanda tangan header tanpa mengeksekusi file.
2. Memisahkan identifikasi format dari parsing metadata dan dari jenis analisis lainnya.
3. Menyediakan model data dan status hasil yang eksplisit serta dapat diserialisasi ke JSON.
4. Memilih engine berdasarkan kapabilitas yang dideklarasikan, bukan berdasarkan asumsi.
5. Menjaga agar penambahan engine, format, dan operasi analisis berikutnya tidak mengubah inti.

v0.1 bukan alat disassembly, decompiler, debugger, atau simbolik eksekutor. Tidak ada perintah
placeholder untuk fitur tersebut.

## Gaya arsitektur: modular monolith

RevSolve berjalan sebagai satu paket Python dengan batas modul yang jelas. Tidak ada layanan
eksternal, database, atau proses latar belakang. Inti (`core/`) tidak mengimpor adapter konkret;
perangkaian dilakukan di `bootstrap.py` sebagai *composition root*.

```text
+--------------------------------------------------------------+
| CLI: cli/app.py, cli/commands/*, cli/render.py               |
| - parsing argumen, exit code, presentasi Rich/JSON           |
+-----------------------------+--------------------------------+
                              |
                              v
+--------------------------------------------------------------+
| Bootstrap: bootstrap.py                                      |
| - membuat AppConfig, mendaftarkan adapter ke EngineRegistry  |
+-----------------------------+--------------------------------+
                              |
                              v
+--------------------------------------------------------------+
| Core: core/orchestrator.py                                   |
| - deteksi, hashing, pemilihan parser, triage, doctor         |
|                                                              |
| core/models.py       core/capabilities.py                    |
| core/registry.py     core/config.py     core/errors.py       |
+-------------+------------------------------+-----------------+
              |                              |
              v                              v
+---------------------------+   +------------------------------+
| Formats: formats/*        |   | Adapters: adapters/*         |
| - detector.py (signature) |   | - lief/adapter.py (metadata) |
| - registry.py (deskripsi) |   | - external.py (probe alat)   |
+-------------+-------------+   +--------------+---------------+
              |                                |
              +---------------+----------------+
                              v
+--------------------------------------------------------------+
| Utils: filesystem.py, hashing.py, subprocess.py              |
| Reporting: reporting/json.py                                 |
+--------------------------------------------------------------+
```

## Modul dan tanggung jawab

### `src/revsolve/core/models.py`

Semua model Pydantic v2 dan enum status. Model utama:

- `BinaryArtifact`: deskripsi standar file yang dianalisis, termasuk path, nama, ukuran, SHA-256,
  format terdeteksi, arsitektur, bitness, endianness, platform, tipe file, status parser,
  metadata, dan peringatan.
- `EngineCapability`: kemampuan runtime satu engine, termasuk format, arsitektur, status
  terpasang, versi, operasi yang didukung, batasan, dan path executable.
- `AnalysisResult`: hasil satu langkah analisis oleh satu engine, dengan `status`, `findings`,
  `warnings`, `timestamp`, dan `duration`.
- `Finding`: observasi atau hipotesis yang dapat dilacak, dengan `status`, `confidence`,
  `evidence`, dan `source_engine`.
- `ProtectionResult`: hasil pemeriksaan proteksi/mitigasi dengan status eksplisit.

Model laporan:

- `FormatDetection`, `FormatInfo`, `FormatsListReport`
- `DetectionReport`
- `TriageReport`
- `DoctorReport`, `PackageStatus`

Semua model laporan memakai `schema_version = "0.1"` dan `generated_at` UTC.

`ParsedMetadata` adalah dataclass internal yang dikembalikan adapter metadata ke orkestrator.
Nilai yang tidak diketahui tetap `None` atau `Architecture.UNKNOWN`; adapter tidak boleh mengisi
nilai tebakan.

### `src/revsolve/core/capabilities.py`

Mendefinisikan kontrak `Protocol`:

- `EngineAdapter`: properti `name` dan method `capability()`.
- `MetadataAdapter(EngineAdapter)`: method `parse(path, detection, max_parse_bytes)`.

Juga menyediakan `capability_supports()` yang menjadi satu-satunya aturan kelayakan engine:

1. Engine harus `available`.
2. Operasi harus ada di `capabilities`.
3. Format harus ada di `supported_formats`.
4. Jika arsitektur diketahui dan engine membatasi arsitektur, arsitektur harus didukung.

Arsitektur `unknown` tidak pernah dipakai untuk menolak engine.

### `src/revsolve/core/registry.py`

`EngineRegistry` menyimpan kapabilitas dan adapter metadata. Registry:

- Menolak nama engine ganda.
- Menolak adapter yang nama kapabilitasnya tidak cocok dengan nama adapter.
- Mengembalikan salinan model agar pemanggil tidak mengubah state internal.
- Menyediakan `compatible_capabilities()`, `select()`, dan `select_metadata_adapter()`.

Engine eksternal yang terdeteksi tetapi belum memiliki adapter tetap terdaftar dengan
`capabilities=[]`. Aturan `capability_supports()` memastikan engine tersebut tidak pernah dipilih.

### `src/revsolve/formats/detector.py`

Identifikasi format murni berbasis tanda tangan. Modul ini:

- Membaca maksimal `HEADER_READ_SIZE = 4096` byte pertama.
- Tidak memanggil LIEF dan tidak melakukan parsing struktur.
- Mengembalikan `FormatDetection` berisi format, confidence, dan evidence yang dapat dibaca
  manusia.
- Menangani ambiguitas `CA FE BA BE` antara Java Class dan Mach-O Universal tanpa menebak.
- Mensyaratkan `MZ` dan `PE\0\0` pada offset `e_lfanew` di dalam jendela header untuk PE.

Detektor tidak mengetahui apakah parser untuk format tersebut tersedia.

### `src/revsolve/formats/registry.py`

Deskripsi statis format untuk `revsolve list`, laporan deteksi, dan laporan doctor. Setiap entri
menyatakan kategori, tanda tangan, tingkat dukungan v0.1, nama engine parser, dan catatan.
Entri raw/firmware memakai `format=None` dan tingkat dukungan `Not supported in v0.1`.

### `src/revsolve/adapters/lief/adapter.py`

Satu-satunya adapter metadata yang diimplementasikan di v0.1. Detail perilaku dan pemetaan
arsitektur ada di [engines.md](engines.md). Poin arsitektur penting:

- LIEF diimpor secara lazy sehingga perintah inti tetap berjalan tanpa ekstra `analysis`.
- Adapter memeriksa ukuran file terhadap `REVSOLVE_MAX_PARSE_BYTES` sebelum memanggil LIEF.
- Peringatan `RuntimeWarning` dari binding LIEF untuk enum rusak diredam; kondisi tersebut
  dilaporkan lewat `ParserStatus.PARTIAL`.
- Endianness Mach-O ditentukan dari empat byte magic mentah pada offset file
  (`0` atau `fat_offset`), karena LIEF menormalkan `header.magic`.
- Kegagalan LIEF dikembalikan sebagai status, bukan exception yang tidak tertangani.

### `src/revsolve/adapters/external.py`

Probe instalasi untuk Ghidra, Rizin, Capstone, angr, dan GDB. Probes hanya menentukan status
terpasang dan versi; tidak ada eksekusi file sampel. Engine eksternal selalu memiliki
`capabilities=[]`.

### `src/revsolve/core/orchestrator.py`

Mengoordinasikan alur tingkat aplikasi:

- `detect()` dan `detection_report()` untuk `revsolve detect`.
- `formats_list()` untuk `revsolve list`.
- `triage()` untuk `revsolve triage`.
- `doctor()` untuk `revsolve doctor`.

Alur `triage()`:

1. Validasi path input dan resolusi path.
2. Ukur ukuran file, deteksi format, hitung SHA-256 streaming, dan hitung entropi byte.
3. Buat `AnalysisResult` untuk `format_detection`.
4. Pilih adapter metadata melalui registry berdasarkan format.
5. Jalankan adapter dengan batas ukuran parsing.
6. Gabungkan metadata, `byte_entropy`, peringatan, batasan, dan saran langkah berikutnya.
7. Kembalikan `TriageReport` dengan `execution_performed=false` dan
   `network_access_performed=false`.

Jika format hanya didukung untuk identifikasi, orkestrator tidak memanggil parser dan mencatat
status `Unsupported` beserta alasannya.

### `src/revsolve/bootstrap.py`

Composition root:

- Membuat `LiefAdapter` dengan batas parsing dari konfigurasi.
- Mendaftarkan adapter metadata tersebut ke registry.
- Mendaftarkan kapabilitas hasil probes eksternal.

Tidak ada modul inti lain yang mengimpor `adapters.lief` atau `adapters.external`.

### `src/revsolve/utils/`

- `filesystem.py`: validasi input, pembacaan header terbatas, penulisan file output UTF-8 dengan
  newline LF, dan pembuatan direktori induk.
- `hashing.py`: SHA-256 streaming dan entropi Shannon per byte dengan memori terbatas.
- `subprocess.py`: eksekusi alat tepercaya dengan daftar argumen, tanpa `shell=True`, timeout,
  dan pembacaan output yang dibatasi.

### `src/revsolve/reporting/json.py`

Serialisasi Pydantic ke JSON dengan indentasi 2 spasi dan newline akhir. Digunakan untuk output
`--json` dan file `--output`.

### `src/revsolve/cli/`

- `app.py`: mendaftarkan perintah singkat `list`, `detect`, `triage`, dan `doctor`,
  opsi global `--version` dan `--verbose`.
- `commands/*.py`: validasi konfigurasi, pemanggilan orkestrator, penulisan output, dan
  penerjemahan error ke exit code.
- `render.py`: presentasi Rich untuk terminal dan error JSON ke `stderr`.

## Pemisahan jenis analisis

v0.1 memisahkan tanggung jawab berikut secara konseptual dan pada kontrak engine:

| Lapisan | Status v0.1 | Modul/representasi |
| --- | --- | --- |
| Identifikasi format | Diimplementasikan | `formats/detector.py` |
| Parsing metadata | Diimplementasikan untuk ELF/PE/Mach-O | `adapters/lief/adapter.py` |
| Analisis statis (strings, simbol, fungsi) | Belum ada | `EngineOperation.STATIC_ANALYSIS` |
| Disassembly | Belum ada | `EngineOperation.DISASSEMBLY` |
| Decompilation | Belum ada | `EngineOperation.DECOMPILATION` |
| Analisis dinamik/debugging | Belum ada, file tidak pernah dijalankan | `EngineOperation.DYNAMIC_DEBUGGING` |
| Eksekusi simbolik | Belum ada | `EngineOperation.SYMBOLIC_EXECUTION` |
| Analisis logika | Belum ada | `EngineOperation.LOGIC_ANALYSIS` |

Enum operasi sudah tersedia agar adapter berikutnya dapat mendeklarasikan kapabilitas tanpa
mengubah inti. Namun tidak ada command atau adapter placeholder yang mengklaim dukungan tersebut.

## Penanganan error dan exit code

Semua error yang diharapkan diturunkan dari `RevSolveError`:

| Exception | Exit code | Kondisi |
| --- | --- | --- |
| `InputPathError` | 2 | Path tidak ada, direktori, bukan file reguler, tidak dapat dibaca, atau path tidak valid. |
| `ConfigError` | 2 | Nilai variabel lingkungan tidak valid. |
| `OutputError` | 1 | Laporan tidak dapat ditulis ke path output. |

Pada mode teks, error ditampilkan sebagai panel Rich di `stderr`. Pada mode `--json`, `stderr`
berisi objek JSON `{"error": {"type", "message", "hint"}}` dan `stdout` tetap kosong.

Kegagalan parser terhadap file rusak bukan error perintah. File tetap menghasilkan laporan
dengan status `Partial`, `Failed`, `Unsupported`, atau `Skipped`, peringatan yang relevan, dan
exit code `0`.

## Batas keamanan dan sumber daya

- Tidak ada eksekusi file yang dianalisis.
- Tidak ada akses jaringan.
- Hanya header maksimal 4096 byte yang dibaca untuk deteksi.
- LIEF tidak dipanggil untuk file yang melebihi `REVSOLVE_MAX_PARSE_BYTES`.
- Hashing dan entropi membaca file secara streaming per 1 MiB.
- Probes eksternal hanya menjalankan perintah versi alat tepercaya dengan argumen eksplisit,
  tanpa shell, timeout `REVSOLVE_TOOL_TIMEOUT_SECONDS`, dan output dibaca maksimal
  `REVSOLVE_MAX_TOOL_OUTPUT_BYTES`.
- Output proses eksternal ditampung di file sementara agar memori RevSolve tidak tumbuh tanpa
  batas; pembacaan kembali dibatasi oleh `REVSOLVE_MAX_TOOL_OUTPUT_BYTES`.

## Konfigurasi

`AppConfig` bersifat immutable dan dibaca dari lingkungan saat perintah dijalankan:

- `REVSOLVE_MAX_PARSE_BYTES` (default 256 MiB)
- `REVSOLVE_TOOL_TIMEOUT_SECONDS` (default 5.0 detik)
- `REVSOLVE_MAX_TOOL_OUTPUT_BYTES` (default 65536 byte)
- `REVSOLVE_LOG_LEVEL` (default `WARNING`)

Nilai integer harus positif. Nilai float harus positif dan terbatas (bukan `nan` atau `inf`).

## Arah pengembangan berikutnya

Milestone berikutnya dapat menambahkan adapter baru tanpa mengubah `formats/detector.py`:

1. Tambahkan adapter yang mengimplementasikan `MetadataAdapter` atau kontrak operasi baru.
2. Daftarkan kapabilitas hanya untuk format, arsitektur, dan operasi yang benar-benar didukung.
3. Daftarkan adapter di `bootstrap.py`.
4. Tambahkan test dengan fixture dan simulasi engine tidak tersedia.

Lihat [engines.md](engines.md) dan [development.md](development.md) untuk aturan integrasi.

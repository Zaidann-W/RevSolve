# Engine dan Adapter di RevSolve v0.1

RevSolve memisahkan **engine** (alat atau library yang melakukan pekerjaan teknis) dari **inti**
(model, registry, orkestrator). Engine hanya dipanggil melalui adapter yang mendeklarasikan
kapabilitasnya secara jujur.

## Prinsip kapabilitas

Setiap engine terdaftar sebagai `EngineCapability` dengan field:

- `engine_name`: nama unik engine.
- `available`: apakah engine terdeteksi terpasang dan dapat dipakai.
- `version`: versi jika diketahui.
- `supported_formats`: daftar format yang benar-benar didukung.
- `supported_architectures`: daftar arsitektur yang didukung; kosong berarti tidak dibatasi
  oleh daftar eksplisit.
- `capabilities`: daftar `EngineOperation` yang benar-benar diimplementasikan.
- `limitations`: batasan dan alasan jika ada kemampuan yang belum tersedia.
- `executable_path`: path executable untuk alat eksternal, jika relevan.

Aturan pemilihan di `core/capabilities.py`:

```text
engine dipilih jika:
  available == True
  dan operasi ada di capabilities
  dan format ada di supported_formats
  dan (arsitektur tidak diketahui
       atau supported_architectures kosong
       atau arsitektur ada di supported_architectures)
```

Konsekuensi penting:

- Engine yang terpasang tetapi `capabilities=[]` tidak pernah dipilih.
- Engine yang tidak terpasang tidak pernah dipilih meskipun formatnya didukung.
- Arsitektur `unknown` tidak pernah membuat engine ditolak karena arsitektur.
- Metadata hasil detektor tanda tangan tidak pernah dipakai untuk mengklaim dukungan engine.

## LIEF (adapter metadata)

LIEF adalah satu-satunya adapter analisis yang diimplementasikan di v0.1.

| Properti | Nilai |
| --- | --- |
| Nama engine | `lief` |
| Dependensi | Paket Python `lief>=1.0,<2.0` melalui ekstra `analysis` atau `dev` |
| Operasi | `metadata_parsing` saja |
| Format | ELF, PE, Mach-O, Mach-O Universal |
| Arsitektur yang dideklarasikan | x86, x86_64, arm, aarch64, mips, powerpc, riscv |
| Versi | Dilaporkan dari `lief.__version__` saat runtime |

### Perilaku adapter

1. **Import lazy.** LIEF hanya diimpor saat adapter dibuat/dipanggil. Perintah inti seperti
   `revsolve list` dan `revsolve detect` tetap berfungsi tanpa LIEF.
2. **Logging LIEF dimatikan.** `lief.logging.disable()` dipanggil setelah import agar pesan
   internal LIEF tidak mengganggu output JSON.
3. **Batas ukuran.** Sebelum parsing, ukuran file dibandingkan dengan
   `REVSOLVE_MAX_PARSE_BYTES`. Jika melebihi batas, adapter mengembalikan
   `ParserStatus.SKIPPED` tanpa memanggil LIEF.
4. **Tidak ada eksekusi.** Hanya `lief.parse()` atau `lief.MachO.parse()` yang dipanggil pada
   representasi file; tidak ada proses eksternal atau pemuatan kode biner.
5. **Error menjadi status.** Exception LIEF ditangkap dan dikembalikan sebagai
   `ParserStatus.FAILED` dengan peringatan. Peringatan `RuntimeWarning` akibat enum rusak pada
   header malformed diredam di sekitar pemanggilan LIEF dan dilaporkan melalui status
   `PARTIAL`/`FAILED`.
6. **Tipe objek diverifikasi.** Jika LIEF mengembalikan objek yang tidak sesuai dengan format
   hasil detektor (misalnya detektor mendeteksi ELF tetapi LIEF membuat objek PE), adapter
   melaporkan `FAILED`.

### Pemetaan format dan arsitektur

| Format | Cara LIEF dipanggil | Arsitektur dari |
| --- | --- | --- |
| ELF | `lief.parse(path)` | `header.machine_type` |
| PE | `lief.parse(path)` | `header.machine` |
| Mach-O | `lief.parse(path)` | `header.cpu_type` |
| Mach-O Universal | `lief.MachO.parse(path)` lalu iterasi slice | `header.cpu_type` per slice |

Pemetaan arsitektur mencakup x86, x86_64, arm, aarch64, mips, powerpc, dan riscv. Nilai yang
tidak dikenali tidak dipaksa menjadi arsitektur tertentu; hasilnya `unknown` dengan peringatan.

Untuk Mach-O, endianness dibaca dari empat byte magic mentah di file (offset `0` atau
`fat_offset`) alih-alih dari `header.magic` yang dinormalkan LIEF.

Untuk file Universal, arsitektur utama hanya diisi jika semua slice memiliki arsitektur yang
sama. Jika slice berbeda, `artifact.architecture` bernilai `unknown` dan daftar
`artifact.architectures` serta `metadata.slices` memuat detail per slice.

### Batasan LIEF di v0.1

- Hanya metadata pasif; belum ada ekstraksi simbol lengkap, string, fungsi, atau CFG.
- Belum ada disassembly, decompilation, analisis dinamik, atau eksekusi simbolik.
- Java Class, DEX, OAT, dan WebAssembly tidak ditangani LIEF di v0.1.
- Format raw/firmware tidak didukung.
- File yang melebihi batas parsing dilaporkan `Skipped`, bukan dianalisis sebagian.
- Kualitas metadata bergantung pada LIEF 1.x dan dapat berbeda untuk biner yang sangat tidak
  standar.

## Engine eksternal (probe instalasi)

Engine berikut terdaftar di registry agar `revsolve doctor` dan laporan triage dapat
menunjukkan status pemasangan. Tidak ada adapter analisis yang diimplementasikan untuk mereka
di v0.1, sehingga `capabilities` selalu kosong dan engine tidak pernah dipilih.

| Engine | Metode deteksi | Perintah probe versi | Operasi yang direncanakan (belum ada) |
| --- | --- | --- | --- |
| Ghidra | `GHIDRA_INSTALL_DIR` atau `GHIDRA_HOME` menunjuk direktori dengan `support/analyzeHeadless` atau `support/analyzeHeadless.bat`; atau `analyzeHeadless`/`analyzeHeadless.bat` di `PATH`. Versi dibaca dari `Ghidra/application.properties`. | Tidak ada eksekusi untuk probe Ghidra. | Decompilation/analisis headless. |
| Rizin | `rizin` di `PATH` | `rizin -v` | Analisis statis/disassembly. |
| Capstone | Paket Python `capstone` dapat ditemukan (`importlib.util.find_spec`). | Tidak ada eksekusi. | Disassembly. |
| angr | Paket Python `angr` dapat ditemukan. | Tidak ada eksekusi. | Eksekusi simbolik. |
| GDB | `gdb` di `PATH` | `gdb --version` | Debugging dinamik (di luar cakupan triage statis). |

Untuk alat yang menjalankan perintah versi (Rizin dan GDB), RevSolve memakai
`utils/subprocess.run_tool()`:

- Argumen berupa daftar eksplisit, tanpa `shell=True`.
- `stdin` diarahkan ke `DEVNULL`.
- Timeout dari `REVSOLVE_TOOL_TIMEOUT_SECONDS`.
- Output ditampung di file sementara dan dibaca kembali maksimal
  `REVSOLVE_MAX_TOOL_OUTPUT_BYTES`.
- Kegagalan atau timeout dilaporkan di `limitations`, bukan membuat perintah crash.

Probe tidak pernah menerima path file sampel pengguna sebagai argumen.

### Arti status di `doctor`

- `Installed = No`: engine tidak ditemukan.
- `Installed = Yes`, `RevSolve v0.1 capabilities = None (adapter not implemented)`: engine
  terdeteksi, tetapi belum terintegrasi.
- `LIEF`: `metadata_parsing` aktif bila paket terpasang.

## Engine yang direncanakan

Nama operasi di `EngineOperation` sudah mencakup:

- `metadata_parsing`
- `static_analysis`
- `disassembly`
- `decompilation`
- `symbolic_execution`
- `dynamic_debugging`
- `logic_analysis`

Keberadaan enum ini **bukan** berarti operasinya sudah tersedia. Tidak ada command CLI untuk
operasi tersebut di v0.1.

## Aturan menambahkan engine atau adapter baru

Saat mengintegrasikan engine baru pada milestone berikutnya:

1. **Definisikan kontrak dulu.** Jika engine melakukan metadata, implementasikan
   `MetadataAdapter`. Untuk operasi lain, tambahkan `Protocol` baru di `core/capabilities.py`
   dan perluas `EngineRegistry` tanpa mengimpor tipe konkret dari `adapters/`.
2. **Deklarasikan hanya kemampuan nyata.** Isi `supported_formats`, `supported_architectures`,
   dan `capabilities` sesuai implementasi yang benar-benar diuji.
3. **Tangani engine tidak tersedia.** `capability().available` harus `False` tanpa exception
   bila dependensi tidak terpasang, dan operasi harus mengembalikan status
   `UNAVAILABLE`/`SKIPPED` dengan peringatan.
4. **Jangan pernah mengeksekusi sampel saat triage.** Jika engine membutuhkan eksekusi
   (debugger, symbolic execution), integrasikan pada jalur perintah terpisah dengan izin
   eksplisit dan sandbox, bukan di `triage`.
5. **Batasi sumber daya.** Gunakan timeout, batas output, batas ukuran file, dan argumen
   eksplisit tanpa shell untuk semua proses eksternal.
6. **Jangan menebak.** Field yang tidak dapat diverifikasi harus `unknown`/`None`/status
   ketidakpastian yang sesuai.
7. **Daftarkan di composition root.** Tambahkan adapter di `bootstrap.py`, bukan di modul inti.
8. **Uji jalur penting.** Minimal: engine tersedia, engine tidak tersedia, format tidak
   didukung, file rusak, batas ukuran, dan bukti bahwa engine tanpa kapabilitas tidak dipilih.

## Matriks kapabilitas v0.1

| Operasi | LIEF | Ghidra | Rizin | Capstone | angr | GDB |
| --- | --- | --- | --- | --- | --- | --- |
| Metadata parsing | Ya (ELF/PE/Mach-O) | Tidak | Tidak | Tidak | Tidak | Tidak |
| Static analysis | Tidak | Tidak | Tidak | Tidak | Tidak | Tidak |
| Disassembly | Tidak | Tidak | Tidak | Tidak | Tidak | Tidak |
| Decompilation | Tidak | Tidak | Tidak | Tidak | Tidak | Tidak |
| Symbolic execution | Tidak | Tidak | Tidak | Tidak | Tidak | Tidak |
| Dynamic debugging | Tidak | Tidak | Tidak | Tidak | Tidak | Tidak |
| Logic analysis | Tidak | Tidak | Tidak | Tidak | Tidak | Tidak |

Tidak ada adapter yang diklaim tersedia untuk operasi selain metadata parsing di v0.1.

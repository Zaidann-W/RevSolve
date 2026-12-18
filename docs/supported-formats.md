# Format yang Didukung di RevSolve v0.1

Dokumen ini merinci matriks dukungan, aturan identifikasi tanda tangan, metadata yang
diekstrak, dan arti status hasil.

## Ringkasan matriks

| Format | Kategori | Tanda tangan | Deteksi | Parsing metadata | Parser |
| --- | --- | --- | --- | --- | --- |
| ELF 32/64-bit | Native Executable | `7F 45 4C 46` | Ya | Ya | LIEF |
| PE32 / PE32+ | Native Executable | `4D 5A` dan `50 45 00 00` | Ya | Ya | LIEF |
| Mach-O 32/64-bit | Native Executable | `FE ED FA CE`, `CE FA ED FE`, `FE ED FA CF`, `CF FA ED FE` | Ya | Ya | LIEF |
| Mach-O Universal (Fat) | Native Executable | `CA FE BA BE`, `BE BA FE CA` | Ya | Ya | LIEF |
| Java Class | Managed Runtime / Bytecode | `CA FE BA BE` + versi class | Ya | Tidak (identifikasi saja) | - |
| DEX | Managed Runtime / Bytecode | `64 65 78 0A` + versi | Ya | Tidak (identifikasi saja) | - |
| OAT | Managed Runtime / Bytecode | `6F 61 74 0A` | Ya | Tidak (identifikasi saja) | - |
| WebAssembly | Virtual Machine Format | `00 61 73 6D` + versi | Ya | Tidak (identifikasi saja) | - |
| Raw binary / firmware / memory dump | Raw Binary / Firmware | Tidak ada magic tetap | Tidak | Tidak | - |

Satu-satunya engine parser yang terdaftar untuk metadata di v0.1 adalah LIEF melalui ekstra
`analysis`. Jika LIEF tidak terpasang, ELF/PE/Mach-O tetap terdeteksi, tetapi metadata tidak
diekstrak.

## Aturan identifikasi

Detektor membaca maksimal 4096 byte pertama file. Detektor tidak memanggil LIEF, tidak mengikuti
pointer di luar jendela header, dan tidak mengeksekusi file.

### ELF

- Magic `7F 45 4C 46` di awal file menghasilkan `ELF` dengan confidence `0.99`.
- Detektor tidak memvalidasi class, data encoding, machine, atau tipe file; itu tugas parser.
- File 4 byte `7F 45 4C 46` tetap dikenali sebagai ELF, lalu parser melaporkan `Partial` atau
  `Failed` sesuai kemampuan LIEF.

### PE

PE hanya dikenali jika semua syarat berikut terpenuhi:

1. Dua byte pertama `MZ`.
2. File cukup panjang untuk membaca DWORD di offset `0x3C` (`e_lfanew`).
3. `e_lfanew` menunjuk ke offset minimal `0x40` dan empat byte pada offset tersebut masih berada
   di dalam jendela header 4096 byte.
4. Empat byte tersebut adalah `PE\0\0`.

Jika hanya `MZ` yang cocok tetapi syarat lain gagal, hasilnya `Unknown` dengan evidence yang
menjelaskan alasannya. Pendekatan ini menghindari false positive pada file teks atau data yang
kebetulan diawali `MZ`.

### Mach-O

Empat magic Mach-O dikenali:

| Byte di file | Arti |
| --- | --- |
| `CE FA ED FE` | Mach-O 32-bit, little-endian |
| `CF FA ED FE` | Mach-O 64-bit, little-endian |
| `FE ED FA CE` | Mach-O 32-bit, big-endian |
| `FE ED FA CF` | Mach-O 64-bit, big-endian |

Detektor tidak menentukan arsitektur dari magic; arsitektur berasal dari metadata CPU LIEF.

### Mach-O Universal (Fat) dan Java Class

Keduanya berbagi magic `CA FE BA BE`. Detektor membedakannya secara konservatif:

1. Untuk magic `CA FE BA BE` (big-endian), empat byte berikutnya dibaca sebagai jumlah
   arsitektur fat (`nfat_arch`). Jika nilainya 1 sampai 32, file dianggap Mach-O Universal.
   Tabel fat yang tidak lengkap di jendela header tetap dikenali sebagai Mach-O Universal
   dengan confidence lebih rendah (`0.90`).
2. Untuk magic `BE BA FE CA` (byte-swapped), jumlah slice dibaca little-endian. Jika 1 sampai
   32, file dianggap Mach-O Universal. Jika di luar rentang itu, hasilnya `Unknown`.
3. Jika bukan fat yang masuk akal dan magic aslinya `CA FE BA BE`, empat byte berikutnya
   ditafsirkan sebagai `minor_version` dan `major_version` Java Class (big-endian). Major 45
   sampai 100 dianggap Java Class yang didukung.
4. Jika hanya ada 4 byte `CA FE BA BE`, atau delapan byte tidak cocok dengan aturan fat maupun
   versi Java yang didukung, hasilnya `Unknown`. RevSolve tidak menebak.

Urutan ini memanfaatkan fakta bahwa versi major Java Class yang didukung selalu 45 atau lebih,
sehingga tidak bertabrakan dengan jumlah slice fat yang wajar (1-32).

### DEX

- Magic `64 65 78 0A` (`dex\n`) diperlukan.
- Jika byte 4-7 berbentuk tiga digit ASCII diikuti byte nol, versi dicatat di evidence dan
  confidence `0.99`.
- Jika field versi tidak standar atau file terpotong setelah magic, format tetap `DEX` dengan
  confidence `0.90` dan evidence yang menjelaskan kondisinya.

### OAT

- Magic `6F 61 74 0A` (`oat\n`) di awal file menghasilkan `OAT` dengan confidence `0.99`.

### WebAssembly

- Magic `00 61 73 6D` diperlukan.
- Versi standar `01 00 00 00` menghasilkan confidence `0.99`.
- Versi lain tetap dikenali sebagai WebAssembly dengan confidence `0.95` dan catatan bahwa
  versinya bukan versi standar.
- File yang terpotong sebelum field versi dikenali dengan confidence `0.90`.

### Unknown

`Unknown` dikembalikan untuk:

- file kosong;
- tidak ada tanda tangan yang dikenal;
- header PE yang tidak lengkap atau tidak konsisten;
- prefix `CA FE BA BE` yang ambigu atau tidak cocok dengan aturan fat/Java.

File kosong tetap diproses sampai laporan triage: ukuran `0`, SHA-256 file kosong, entropi
`0.0`, status parser `Unsupported`, dan peringatan bahwa tidak ada tanda tangan.

## Metadata yang diekstrak

Semua metadata berasal dari LIEF 1.x. Nilai yang tidak tersedia atau tidak konsisten tidak
diisi dengan tebakan.

### ELF

Field utama pada `artifact`:

- `architecture`: dipetakan dari machine type LIEF.
- `bitness`: 32 atau 64 dari ELF class.
- `endianness`: `Little Endian` atau `Big Endian` dari data encoding.
- `platform`: `Android` jika LIEF mendeteksi target Android; selain itu dipetakan dari OS ABI
  (misalnya `Linux`, `FreeBSD`, `Unix (System V ABI)`).
- `file_type`: `Executable`, `Shared object`, `Relocatable object`, `Core file`, atau
  `Position-independent executable (PIE)` untuk `DYN` dengan flag PIE.

Metadata tambahan:

- `elf_class`, `os_abi`, `entrypoint`, `is_pie`
- `section_count`, `segment_count`
- `imported_function_count`, `exported_function_count`
- `libraries` (jika ada)
- `interpreter` (jika ada)

Header ELF yang tidak konsisten (class/data/machine/file type tidak valid) menghasilkan status
`Partial` tanpa metadata yang dipaksakan.

### PE

Field utama pada `artifact`:

- `architecture`: dipetakan dari machine type (x86, x86_64, arm, aarch64, mips, powerpc,
  riscv).
- `bitness`: 64 untuk PE32+, 32 untuk PE32.
- `endianness`: `Little Endian`.
- `platform`: `Windows` untuk subsystem Windows/native, `UEFI` untuk subsystem EFI, `Xbox`,
  `POSIX`, atau `OS/2` bila sesuai; `null` jika subsystem tidak dipetakan.
- `file_type`: misalnya `PE32+ executable (console subsystem)` atau
  `PE32 executable (GUI subsystem)`, dibentuk dari tipe PE, karakteristik DLL, dan subsystem.

Metadata tambahan:

- `pe_type`, `machine_type`, `subsystem`, `is_dll`
- `entrypoint` (virtual address), `entrypoint_rva`, `image_base`
- `section_count`, `import_count`, `export_count`
- `imported_libraries` (jika ada)
- `has_resources`, `has_signatures`, `has_tls`, `has_relocations` bila LIEF menyediakannya

Jika machine type atau magic optional header tidak dikenali, status menjadi `Partial`. Jika LIEF
tidak dapat membuat objek PE (misalnya header terpotong), status menjadi `Failed` dan field
arsitektur tetap `unknown`.

### Mach-O tunggal

Field utama:

- `architecture`: dipetakan dari CPU type (x86, x86_64, arm, aarch64, mips, powerpc).
- `bitness`: dari flag 64-bit header.
- `endianness`: dibaca dari empat byte magic mentah di file pada offset `fat_offset` (0 untuk
  Mach-O tunggal). Pendekatan ini menghindari asumsi dari magic yang dinormalkan LIEF.
- `platform`: `Apple (Mach-O)` jika build version tidak tersedia; jika tersedia dipetakan ke
  platform LIEF (misalnya `macOS`, `iOS`, `iOS Simulator`, `tvOS`, `watchOS`, `visionOS`).
- `file_type`: `Executable`, `Dynamic library`, `Bundle`, `Object file`, `Core file`,
  `Dynamic linker`, `Kernel extension`, dan seterusnya.

Metadata tambahan:

- `cpu_type`, `file_type`, `entrypoint`
- `section_count`, `segment_count`, `dylib_count`
- `imported_function_count`, `exported_function_count`
- `libraries` (jika ada)

CPU type yang tidak dipetakan menghasilkan arsitektur `unknown`, peringatan, dan status
`Partial`.

### Mach-O Universal (Fat)

Satu file berisi beberapa slice Mach-O. Laporan triage:

- `architecture` bernilai `unknown` bila slice memiliki arsitektur berbeda; jika semua slice
  memiliki arsitektur yang sama dan terpetakan, arsitektur tersebut yang dipakai.
- `architectures` berisi daftar arsitektur slice yang terpetakan secara unik.
- `bitness` diisi hanya jika semua slice sepakat; jika tidak, `null`.
- `endianness` diisi hanya jika semua slice sepakat dan diketahui.
- `platform` diisi hanya jika semua slice melaporkan platform yang sama.
- `file_type` berbentuk `Universal binary (N slices)`.
- Metadata berisi `slice_count` dan `slices`, yaitu daftar berisi `index`, `architecture`,
  `bitness`, `endianness`, `file_type`, dan `entrypoint` untuk setiap slice.

Jika ada slice yang arsitekturnya tidak dipetakan, status menjadi `Partial` dengan peringatan
yang menyebut nomor slice.

### Metadata umum

Setiap laporan triage menambahkan:

- `sha256`: hash SHA-256 seluruh file, dihitung secara streaming.
- `metadata.byte_entropy`: entropi Shannon seluruh file dalam bit per byte, dibulatkan 4 angka
  desimal. File kosong bernilai `0.0`; file dengan satu nilai byte berulang juga `0.0`; data
  yang tersebar merata di 256 nilai byte mendekati `8.0`.
- `warnings`: daftar peringatan parser, termasuk alasan status `Partial`/`Failed`/`Skipped`.

Entropi bersifat informasional. Nilai tinggi dapat berasal dari data terkompresi, gambar, atau
data terenkripsi; nilai tersebut tidak membuktikan packing atau enkripsi.

## Arti status

### `ParserStatus`

| Status | Arti |
| --- | --- |
| `Parsed` | Parser membaca metadata yang konsisten. |
| `Partial` | Sebagian metadata tidak valid atau tidak dipetakan; field tidak diketahui dibiarkan kosong/unknown. |
| `Failed` | Parser tidak dapat membuat objek biner atau menghadapi error parsing. |
| `Unsupported` | Format tidak dikenali atau hanya didukung untuk identifikasi di v0.1. |
| `Unavailable` | Format membutuhkan engine parser yang tidak terpasang. |
| `Skipped` | Parsing dilewati karena ukuran file melebihi `REVSOLVE_MAX_PARSE_BYTES`. |

### `AnalysisStatus`

| Status | Arti |
| --- | --- |
| `Completed` | Langkah analisis selesai. |
| `Partial` | Langkah analisis selesai sebagian. |
| `Failed` | Langkah analisis gagal. |
| `Skipped` | Langkah analisis tidak dijalankan (engine tidak tersedia atau batas ukuran). |
| `Unsupported` | Langkah analisis tidak didukung untuk format tersebut. |

### `ProtectionStatus` dan `FindingStatus`

Model `ProtectionResult` dan `Finding` tersedia untuk hasil analisis berikutnya dengan status
eksplisit:

- `ProtectionStatus`: `Enabled`, `Disabled`, `Unknown`, `Unsupported`, `Inconclusive`.
- `FindingStatus`: `Confirmed`, `Possible`, `Unverified`, `Inconclusive`.

v0.1 tidak membuat klaim proteksi (seperti NX, PIE, ASLR, atau canary) dari metadata parser.
Model tersebut disiapkan untuk milestone analisis berikutnya dan tidak diisi dengan nilai
tebakan.

## Format yang belum didukung

### Java Class

Hanya magic dan versi class (major 45-100) yang dikenali. Parsing constant pool, method, field,
dan atribut direncanakan untuk milestone berikutnya. File dengan major di luar 45-100 atau
header yang ambigu dilaporkan `Unknown`.

### DEX, OAT, WebAssembly

Ketiganya hanya diidentifikasi dari magic dan (untuk DEX/WASM) field versi. Tidak ada metadata
seperti daftar kelas, method, section, atau import yang diekstrak di v0.1.

### Raw binary, firmware, memory dump

Tidak ada magic tetap sehingga tidak dapat diidentifikasi tanpa konfigurasi eksplisit format
dan arsitektur. Fitur ini belum tersedia di v0.1. File yang tidak dikenali dilaporkan `Unknown`
dengan saran untuk memeriksa header di hex viewer.

### Format lain

Tidak ada deteksi untuk format lain seperti .NET assemblies (di luar PE), APK, ZIP, PDF, atau
filesystem image. Jika tidak ada tanda tangan yang cocok, hasilnya `Unknown`.

## Pemetaan arsitektur

Arsitektur hanya diisi jika metadata format memberikan bukti yang dapat dipetakan:

| Keluarga format | Sumber | Nilai `Architecture` |
| --- | --- | --- |
| ELF | `machine_type` | `x86`, `x86_64`, `arm`, `aarch64`, `mips`, `powerpc`, `riscv`, atau `unknown` |
| PE | `machine` | `x86`, `x86_64`, `arm`, `aarch64`, `mips`, `powerpc`, `riscv`, atau `unknown` |
| Mach-O | `cpu_type` | `x86`, `x86_64`, `arm`, `aarch64`, `mips`, `powerpc`, atau `unknown` |

Detektor tanda tangan tidak pernah mengisi arsitektur. Format yang hanya diidentifikasi
(Java Class, DEX, OAT, WebAssembly) dan file `Unknown` selalu memiliki arsitektur `unknown`.

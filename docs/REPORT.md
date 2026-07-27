# ios_runtime — промежуточный отчёт

Исследуемый файл:

- Mach-O: `ios_runtime_arm64`
- SHA-256: `dcf1ed042ee34c8074a0bf9afb0155654a12317cb0f9ebf4fa26a67895692f29`
- Архитектура: ARM64
- Тип: dynamic library
- `LC_ENCRYPTION_INFO_64.cryptid`: `0`
- IDA image base: `0`

## Структура защиты

В бинарнике одновременно используются:

1. control-flow flattening с 32-битной state-переменной;
2. прямые Darwin syscalls через `SVC 0`;
3. удалённые имена импортов и заполняемый во время исполнения GOT;
4. защищённые строки в writable-сегменте `__DATA0,__content0`;
5. interpose-хуки чтения и отображения файлов;
6. ложные ветки с `UDF`/`BRK`, лишние syscall-константы и opaque predicates.

Самая крупная найденная flattened-функция — `0x7146C`:

- размер: 42 612 байт;
- basic blocks: 1 378;
- cyclomatic complexity: примерно 1 008.

## Interpose

Секция `__DATA,__interpose` расположена по `0x13D340` и содержит четыре пары:

| Replacement | Original | Роль |
|---:|---:|---|
| `0x14F80` | blank self-symbol | внутренний loader/runtime hook |
| `0x15768` | `_read` | защищённое чтение |
| `0x15DA8` | `_pread` | защищённое позиционное чтение |
| `0x7130C` | `_mmap` | защищённое отображение страниц |

`0x7130C` передаёт управление в крупное RASP-ядро `0x7146C`.

## Прямые syscalls

Номера восстановлены из локальных зашифрованных таблиц, а не угаданы по
аргументам. Значения сверены с `iPhoneOS.sdk/usr/include/sys/syscall.h`.

| Функция | Адреса `SVC` | Syscall | Назначение |
|---|---|---|---|
| `rasp_csops_sysctl_core` `0x7146C` | `0x79950`, `0x79AF8` | `csops(169)` | code-signing / process state |
| | `0x7B184` | `sysctl(202)` | process/RASP query |
| `rasp_sysctl_kern_proc` `0x85D4C` | `0x85F48` | `sysctl(202)` | kernel/process query |
| `rasp_sysctlbyname_check` `0x86C90` | `0x87058` | `sysctlbyname(274)` | protected named kernel query |
| `jb_access_path_scan_1` `0x87974` | 14 sites, `0x87B70`–`0x8ACB0` | `access(33)` | jailbreak path scan |
| `jb_access_path_scan_2` `0x8AE18` | 8 sites, `0x8B014`–`0x8CB04` | `access(33)` | jailbreak path scan |
| `jb_filesystem_scan_1` `0xE5C58` | `0xE5F24` | `access(33)` | filesystem artifact check |
| | `0xE6824`, `0xE7200` | `getfsstat64(347)` | mounted filesystem scan |
| | `0xE7864` | `stat64(338)` | filesystem artifact metadata |
| `rasp_setpgid_check` `0xE7A0C` | `0xE82C0` | `setpgid(82)` | process-state / anti-debug check |
| `obf_sysctl_wrapper` `0xEC690` | `0xECA48` | `sysctl(202)` | generic protected wrapper |
| `jb_filesystem_scan_2` `0xECBA8` | `0xED130` | `getfsstat64(347)` | mounted filesystem scan |
| | `0xEDF78`, `0xEE764` | `stat64(338)` | filesystem artifact metadata |
| | `0xEE8B4` | `access(33)` | jailbreak path check |
| `rasp_sysctl_check` `0x11AA88` | `0x11ABA8` | `sysctl(202)` | kernel/process query |

IDA database already contains names for these functions and comments on every
confirmed `SVC`.

## Скрытый IAT / GOT

- `__TEXT,__stubs`: `0x124998–0x125124`, 161 ARM64 stubs по 12 байт.
- `__DATA,__got`: `0x134000–0x1345E0`, 188 pointer slots.
- Всего undefined imports: 248.
- Сохранённые имена: `_dlopen`, `_dlsym`, `_malloc`, `_mmap`, `_pread`, `_read`.
- У остальных импортов имя является пустой строкой.
- Для пустых импортов dyld bind-fixups отсутствуют, поэтому соответствующие
  GOT-слоты на диске равны нулю и должны заполняться runtime-кодом.

Library ordinals не удалены:

| Library | Imports |
|---|---:|
| libSystem | 106 |
| libobjc | 46 |
| UIKit | 25 |
| Foundation | 22 |
| CoreFoundation | 21 |
| Security | 10 |
| CFNetwork | 10 |
| CoreGraphics | 3 |
| WebKit | 2 |
| Metal / CoreText / CoreImage | по 1 |

Для полного восстановления имён подготовлены:

- `scripts/frida_dump_iat.js` — снимает разрешённый GOT в живом процессе и
  декодирует связь ARM64 stub → GOT slot;
- `scripts/ida_import_iat_dump.py` — импортирует JSON в IDA, именует GOT и stubs.

## Строки

`decode_string_stage1` по `0x1104CC`:

- принимает pointer на запись, output buffer и длину;
- использует первые 8 байт записи как два 32-битных seed;
- формирует 8-байтный keystream 32 раундами;
- XOR-ит payload начиная с `input + 8`;
- использует таблицу по `0xB4A971`.

Точная Unicorn-эмуляция дисковой версии реализована в
`scripts/emulate_string_decoder.py`.

Полный статический проход обнаружил 254 вызова, 208 уникальных записей и
получил stage-1 output для каждой уникальной записи. Все результаты являются
нетекстовыми бинарными значениями. Эмуляция конструкторов и pre-init функций
не обнаружила записей в ключ или `__content0`; второго статического декодера
для этих результатов также не найдено. Значительная часть вызовов находится
в ложных CFF-ветках, поэтому этот пул классифицирован как binary/decoy, а не
как скрытый plaintext-пул.

Каталог: `analysis/static_decryption/decoded_records.json`.

## CFF-деобфускатор

`scripts/ida_cff_deobfuscator.py`:

- автоматически выбирает state-slot по числу различных constant stores;
- находит dispatcher по загрузке state и числу входящих рёбер;
- абстрактно исполняет ARM64 decision tree;
- строит отображение `state → case`;
- добавляет имена и комментарии;
- сохраняет JSON-отчёт рядом с входным бинарником;
- опционально заменяет `B dispatcher` прямым `B case`.

Патчинг по умолчанию выключен (`PATCH_DIRECT_BRANCHES = False`).

Dry-run выполнен:

- initializer `0x2B2EC`: 181 state, 153 разрешены как case;
- RASP core `0x7146C`: 259 state, 168 разрешены как case.

## Текущие ограничения

1. Полные имена 242 скрытых импортов отсутствуют в Mach-O string table;
   статически восстановить удалённые значения без внешнего соответствия
   невозможно.
2. 27/181 и 90/259 CFF-состояний двух проверенных функций пока остаются
   циклами decision tree.
3. Патчинг CFF-графа намеренно не применялся.

## Главный executable и остальные части IPA

Подробный анализ сохранившегося `Revolut` находится в
`analysis/IPA_REMAINDER_REPORT.md`. В main binary подтверждены независимые
dyld/filesystem/fork jailbreak-проверки, Device/App Attest и два custom-пула:
29 020 selector/method names и 1 539 class names.

# spec-bank

[English](README.md) · **Русский** · [Архитектура](docs/architecture.md) · [Модель угроз](docs/threat-model.md) · [Замеры](docs/benchmarks.md) · [Разборы на X](https://x.com/Vladimir_Human)

Принимать в рабочий сервис парсер от ИИ, стороннего контрибьютора или срочного хотфикса рискованно, даже если он чисто компилируется: код может неверно разобрать разделитель дроби, сохранить скрытое состояние между вызовами или попытаться расширить память. SpecBank переносит на пользовательские парсеры схему двухбанковых прошивок A/B из встроенных систем. Он компилирует автономный C99 в WebAssembly с фиксированной памятью под Wasmtime, прогоняет статический аудит, эталонные наборы, проверки повторяемости и сверку с эталонной реализацией (`G0`–`G3`) до атомарного переключения активного банка, а после переключения запускает контрольный прогон (`G4`) с автоматическим откатом. Откат возвращает прежний банк без перекомпиляции.

[![CI](https://github.com/Vladimir-Human/spec-bank/actions/workflows/ci.yml/badge.svg)](https://github.com/Vladimir-Human/spec-bank/actions/workflows/ci.yml) [![Release](https://img.shields.io/github/v/release/Vladimir-Human/spec-bank)](https://github.com/Vladimir-Human/spec-bank/releases) [![Runtime](https://img.shields.io/badge/runtime-Rust%201.97%2B%20%C2%B7%20LLVM%2020%2B-1f6feb.svg)](Cargo.toml) [![License: MIT](https://img.shields.io/badge/license-MIT-green.svg)](LICENSE)

<p>
<picture>
  <source media="(prefers-color-scheme: dark)" srcset="docs/assets/hero-replay-dark.svg">
  <source media="(prefers-color-scheme: light)" srcset="docs/assets/hero-replay-light.svg">
  <img src="docs/assets/hero-replay-light.svg" width="680" alt="Запись работы specbank heal ru-price-normalizer --src candidate.c: прохождение G0–G3, атомарное переключение Bank A на Bank B с gen=2, контрольный прогон G4 и хэш-цепочка SHA-256 при сохранении Bank A в резерве для отката.">
</picture>
</p>

Без установки, за 60 секунд: сейчас отвечает `Bank A`, затем `Bank B` проходит `G0`–`G3`, становится активным и падает на контрольном прогоне `G4` после переключения. Какое поколение зафиксирует откат и что продолжит видеть уже открытый клиент с закреплённым снимком? [Ответьте до чтения кода](challenges/01-which-bank.md).

## Первая минута: запуск банка и отказ плохого модуля

### Установка

Выберите один из трёх стартовых путей:

- Готовый архив релиза для Windows x64 и Linux x64 скачивается со страницы [релиза v0.2.1](https://github.com/Vladimir-Human/spec-bank/releases/tag/v0.2.1). Перед распаковкой сверьте `SHA256SUMS.txt` либо запустите локальный установщик с жёсткой проверкой SHA-256: `./scripts/install.sh --version v0.2.1` на Linux x64 (ставит в `~/.local/specbank`, без root) или `.\scripts\install.ps1 -Version v0.2.1` на Windows x64 (ставит в `%LOCALAPPDATA%\specbank`, без прав администратора).
- Сборка из исходников требует Rust `>= 1.97.0` (`edition = "2024"`, минимальная версия для `wasmtime 51.0.1`). Запустите `cargo build --release --workspace --locked`, и в `target/release/` соберутся и бинарник `specbank`, и разделяемая библиотека `specbank_ffi`.
- В образе Docker уже есть LLVM `clang-20`, `lld-20`, Python 3 и Node 24: выполните `docker build -t specbank:0.2.1 .` и `docker run --rm specbank:0.2.1 --version`. Рядом лежит готовый [Dev Container](.devcontainer/devcontainer.json).

Вызовы уже инициализированного банка работают без компилятора C. Операциям, которые компилируют слоты (`init`, `build`, `heal`, C-тесты атак), нужен upstream LLVM `clang >= 20` с парным `wasm-ld` из `lld`, а не Apple Clang. Если автопоиск не находит компилятор, передайте абсолютный путь через переменную `SPECBANK_CLANG`.

### Живой запуск и отказ на этапе G0

Запускайте команды ниже из корня распакованного архива, где лежат `bin/`, `lib/`, `pilots/` и `fixtures/`, либо из собранного репозитория с подстановкой `target/release` вместо `bin` и `lib`. Инициализируйте `ru-price-normalizer` в чистый каталог `./demo-state` и убедитесь, что модуль `mem_grow` отклоняется с кодом возврата `1`, не затрагивая `Bank A`.

Linux / Bash:

```bash
export PATH="$PWD/bin:$PATH"
export SPECBANK_BIN="$PWD/bin/specbank"
export SPECBANK_FFI_DLL="$PWD/lib/libspecbank_ffi.so"

(
  set -euo pipefail
  specbank --version
  specbank --state ./demo-state init ru-price-normalizer --from good --json
  before=$(specbank --state ./demo-state status ru-price-normalizer)
  printf '%s\n' "$before" \
    | grep -Eq 'gen=1 active=A status=Healthy active_sha=[0-9a-f]{12}\b'
  specbank --state ./demo-state eval ru-price-normalizer --utf8 "299.90 ₽"

  rc=0
  msg=$(specbank --state ./demo-state attack ru-price-normalizer mem_grow 2>&1) \
    || rc=$?
  printf '%s (exit=%d)\n' "$msg" "$rc"
  test "$rc" -eq 1
  printf '%s\n' "$msg" | grep -q 'ERR_WASM_OPCODE_FORBIDDEN'
  printf '%s\n' "$msg" | grep -q 'bank_active_unchanged=true'

  after=$(specbank --state ./demo-state status ru-price-normalizer)
  printf '%s\n' "$after"
  test -n "$after"
  test "$before" = "$after"
  echo "Bank A, generation, and active digest unchanged."
)
```

Windows / PowerShell:

```powershell
$env:PATH = "$PWD\bin;$PWD\lib;$env:PATH"
$env:SPECBANK_BIN = "$PWD\bin\specbank.exe"
$env:SPECBANK_FFI_DLL = "$PWD\lib\specbank_ffi.dll"

specbank --version
if ($LASTEXITCODE -ne 0) { throw "specbank --version failed" }
specbank --state ./demo-state init ru-price-normalizer --from good --json
if ($LASTEXITCODE -ne 0) { throw "init failed" }

$before = (specbank --state ./demo-state status ru-price-normalizer) -join "`n"
if ($LASTEXITCODE -ne 0 -or
    $before -notmatch 'gen=1 active=A status=Healthy active_sha=[0-9a-f]{12}\b') {
  throw "Unexpected initial status: $before"
}
specbank --state ./demo-state eval ru-price-normalizer --utf8 "299.90 ₽"
if ($LASTEXITCODE -ne 0) { throw "eval failed" }

$msg = (specbank --state ./demo-state attack ru-price-normalizer mem_grow 2>&1) -join "`n"
$rc = $LASTEXITCODE
Write-Output "$msg (exit=$rc)"
if ($rc -ne 1 -or
    $msg -notmatch 'ERR_WASM_OPCODE_FORBIDDEN' -or
    $msg -notmatch 'bank_active_unchanged=true') {
  throw "Unexpected attack result (exit=$rc)"
}

$after = (specbank --state ./demo-state status ru-price-normalizer) -join "`n"
if ($LASTEXITCODE -ne 0 -or [string]::IsNullOrWhiteSpace($after)) {
  throw "Post-attack status failed"
}
Write-Output $after
if ($before -ne $after) { throw "Active bank state changed unexpectedly" }
Write-Output "Bank A, generation, and active digest unchanged."
```

Что вы увидите в выводе:

- `specbank --version` выводит `specbank 0.2.1`.
- `eval` печатает `ru-price-normalizer [gen=1 bank=A mode=F ...] ok (48 B)` и `"price_kop":29990` (в старых терминалах без ввода UTF-8 передайте `--hex 3239392e393020e282bd`).
- `attack ... mem_grow` завершается с кодом `1`, кодом ошибки `ERR_WASM_OPCODE_FORBIDDEN` и флагом `bank_active_unchanged=true` (код `4` означает отсутствие LLVM, а не сработавшую защиту).
- Строки `before` и `after` у `status` совпадают целиком (`gen=1 active=A status=Healthy active_sha=...`). В `status --json` поля `head.active`, `head.gen` и `head.banks.A.wasm_sha256` не меняются, а `head.ledger_seq` растёт (`2 -> 3`), фиксируя отклонённую атаку в `ledger.jsonl`.

### Вызов того же состояния из Python, Node.js или C

Все три хост-интерфейса открывают `./demo-state` строго на чтение и обходятся без компилятора C.

Python 3.10+ (`ctypes` поверх `specbank_ffi`, без сторонних зависимостей). В активированном виртуальном окружении поставьте локальный SDK командой `pip install -e ./sdk/python` (либо задайте `PYTHONPATH=./sdk/python`). Сохраните код ниже в `price.py` и запустите `python price.py`:

```python
from specbank import SpecBank

with SpecBank(root=".", state="./demo-state", transport="ffi") as sb:
    res = sb.eval("ru-price-normalizer", "299.90 ₽")
    if not res.ok:
        raise RuntimeError(f"eval failed: {res.meta.outcome_name} (ret={res.ret})")
    print("single:", res.decode()["price_kop"], "gen:", res.meta.gen, "bank:", res.meta.bank_name)

    batch = sb.eval_batch("ru-price-normalizer", ["299.90 ₽", "1 499 ₽"], warm=True)
    prices = [item.decode()["price_kop"] if item.ok else None for item in batch.items]
    print("batch:", batch.snapshot.bank_name, batch.snapshot.gen, prices)
```

Если нужна изоляция на уровне процесса ОС, передайте `transport="ipc"` — тот же API заработает через дочерний процесс `specbank serve --stdio --binary`.

Node.js 22+ (бинарный протокол `SBX1` по stdio, без внешних зависимостей; локальный ESM-модуль `sdk/node/specbank.mjs`, в `sdk/node/package.json` указано имя `@vladimir-human/specbank`, в реестр npm в `v0.2.0` пакет не публикуется). Сохраните код в `price.mjs` в корне архива или репозитория и запустите `node price.mjs`:

```js
import { SpecBank, decodeOutput } from "./sdk/node/specbank.mjs";

const sb = await SpecBank.open({ root: ".", state: "./demo-state" });
try {
  const res = await sb.eval("ru-price-normalizer", "299.90 ₽");
  if (!res.ok) throw new Error(`eval failed: ${res.meta.outcome_name} (ret=${res.ret})`);
  console.log("single:", res.decode().price_kop.toString(), "gen:", res.meta.gen.toString());

  const batch = await sb.evalBatch(
    "ru-price-normalizer",
    ["299.90 ₽", "1 499 ₽"],
    { warm: true },
  );
  const prices = batch.items.map((it) =>
    it.ok ? decodeOutput("ru-price-normalizer", it.data).price_kop.toString() : null
  );
  console.log("batch:", batch.snapshot.bank_name, batch.snapshot.gen.toString(), prices);
} finally {
  await sb.close();
}
```

Для нативного хоста на C11 предназначен заголовок [include/specbank_embed.h](include/specbank_embed.h). Полный пример `sb_open` / `sb_eval` / `sb_close` с буферами на стороне вызывающего кода (без освобождения памяти на стороне библиотеки) разобран в [разделе C-хоста](docs/architecture.md#c-host-quickstart). Гостевые слоты на C99 подключают отдельный заголовок `include/slot_abi.h`.

## Как устроена двухбанковая проверка

<p>
<picture>
  <source media="(prefers-color-scheme: dark)" srcset="docs/assets/architecture-dark.svg">
  <source media="(prefers-color-scheme: light)" srcset="docs/assets/architecture-light.svg">
  <img src="docs/assets/architecture-light.svg" width="860" alt="Схема архитектуры SpecBank: логические роли на одном хосте и запись в хранилище под StateLock с пометкой роли, компиляция C99 в WebAssembly с фиксированной памятью 1 МиБ, проверки G0–G4 как единственный путь установки новых банков, чтение активного банка через FFI, stdio и локальный UI, и роль Witness, добавляющая один контрпример с откатом без установки кода кандидата.">
</picture>
</p>

Изменения хранилища сериализуются для каждого пилота блокировкой `StateLock`, а каждая строка `ledger.jsonl` помечается логической ролью (`OWNER`, `DOCTOR`, `WITNESS` или `HOST`). При штатном обновлении только проверки `G0`–`G4` устанавливают собранный `.wasm` в запасной банк и переключают `head.json`. Читающие клиенты (`specbank_ffi`, `specbank serve`, запросы CLI и UI на чтение) открывают хранилище только на чтение по монотонному снимку. Когда проверка `WITNESS` находит контрпример к активному банку, она берёт `StateLock`, добавляет один минимальный вектор в `promoted.jsonl` с обновлением `spec_sha` и проверяет запасной банк на `G0`, `G1` и `G3a`. Если запасной банк проходит проверку, происходит откат на него: `gen+1`, `actor=WITNESS` и статус `Degraded` до повторной проверки под обновлённый `spec_sha`. Если запасной банк тоже не проходит, пилот получает статус `DEGRADED_NEEDS_HEAL` с ошибкой `ERR_BOTH_BANKS_FAILED` и кодом `3`, чтобы оператор остановил трафик и восстановил слот. `WITNESS` никогда не компилирует и не подкладывает `.wasm` кандидата.

Каждая проверенная замена проходит четыре ступени до переключения (`G0`–`G3`) и один контрольный прогон после переключения (`G4`):

- `G0` (сборка и статический аудит) проверяет исходник C99, повторно прогоняет вывод `clang -E`, сравнивает по SHA-256 две изолированные локальные сборки со строгой проверкой `deps.d` и проводит двухфазный разбор WebAssembly: ноль импортов, ровно 9 экспортов, фиксированная память 1 МиБ и только целочисленные инструкции без `float`, `memory.grow`, косвенных вызовов, таблиц, рекурсии и секции `start`.
- `G1` (эталонные и закреплённые векторы) сверяет все публичные эталонные случаи и ранее добавленные регрессионные примеры в чистых экземплярах (`F`-режим).
- `G2` (повторяемость, фаззинг и граничные проверки ABI) прогоняет переиспользуемый экземпляр (`W`-режим после `slot_reset()`) в прямом, обратном и перемешанном порядке и побайтово сверяет вывод с `F`, проверяет фаззинг с фиксированным `seed` и требует возврата `-100` без ловушек на неверных длинах (`-1`, `131073`, `i32::MIN`). Повторяемость ловит случайные утечки состояния примерно на 600 вызовах, но не защищает от намеренного счётчика в BSS в `W`-режиме; `F`-режим от межвызовного состояния в BSS не страдает (см. [Модель угроз](docs/threat-model.md#g2-repeatability-and-the-linear-memory-bss-counter-limit)).
- `G3` (сверка с эталоном и метаморфные законы) проверяет побайтовое совпадение с эталонной реализацией и законы без эталона. Зачем компилировать C99 в WASM, если эталон уже написан? У встроенных пилотов эталон на Rust служит демонстрационным стендом: если у вас уже есть быстрый доверенный парсер на Rust в том же процессе, оставьте его и не берите SpecBank. В реальных пользовательских пилотах (`--pilots-dir`) кандидат пишется отдельно на автономном C99, компилируется в переносной слот на 1 МиБ и сравнивается с модулем `wasm_ref` или подключаемым эталоном на хосте (например, прототипом на Python) вместе с эталонными векторами и метаморфными законами. Смена спецификации остаётся явным действием `OWNER` (`spec_sha256`), а недоверенные патчи `DOCTOR` чинят C99 под уже заданный контракт.
- `G4` (контрольный прогон после переключения) выполняет `canary_k` синтетических проверок сразу после обновления `head.json`, проверяя реальный путь чтения нового банка и автоматический откат `gen+1` целиком (это именно контрольный прогон, а не теневое раздвоение живого трафика). При расхождении пишется `canary_fail` и срабатывает откат (`gen+1`, `actor=HOST`). Новые или обновлённые через `reload()` / `auto_reload=True` клиенты увидят откат; уже выданные ответы он не отменяет, а закреплённые без обновления хэндлы продолжат читать прежний снимок.

Во время выполнения Wasmtime контролирует границы линейной памяти, детерминированный лимит инструкций и таймер прерывания 2 с. После возврата хост сверяет байты `IN` с исходным срезом (проверка равенства после вызова, а не аппаратная защита записи на лету). При включённой канарейке выхода (по умолчанию активна) хост заполняет все 256 КиБ буфера `slot_out_buf` байтом `0xA5` до вызова. При неотрицательном возврате (`0 <= ret <= out_cap`) проверяется неиспользованный хвост `out[ret..out_cap]`, а при отрицательном коде ошибки (`ret < 0`) проверяется весь буфер `OUT` целиком — изменение любого байта даёт `AbiViolation("out_err_dirty")`. На проверенных банках канарейку можно отключить на вызов (`canary=False` / `{ canary: false }` / `SB_FLAG_NO_CANARY` / `--no-canary`), обменивая контроль записи в хвост на скорость пакетов.

### Встроенные и пользовательские пилоты

- `ru-price-normalizer` разбирает строки с российскими ценами, старой ценой, фасовкой, ценой за единицу и скидкой в базисных пунктах в 48-байтовую структуру little-endian.
- `ru-text-hygiene` удаляет невидимые символы, выравнивает пробелы и пунктуацию и выявляет омоглифы кириллицы и латиницы (перенося буквы без подмены и возвращая счётчики) в буфер `32 + N` байт.
- `swm-frame-codec` проверяет и декодирует ограниченный поток бинарных кадров с IEEE CRC32 в `24 + 24*K` байт.
- `custom-pilots/ru-unit-shrinkflation` — декларативный пользовательский пилот для `--pilots-dir`, который выделяет вес, объём, штуки и мультипаки из названий товаров. Каркас нового пилота создаётся командой `specbank new <slug> --dir <pilots-dir>`.

Одиночный вызов слота ограничен 128 КиБ на входе и 256 КиБ на выходе внутри 1 МиБ линейной памяти. Пакетные вызовы (`SBQ1`/`SBR1`) пропускают до 4096 элементов по одному внутри лимитов 16 МиБ на запрос и 32 МиБ на ответ (`16 777 216 - 6 - len(pilot)` байт по `SBX1` IPC).

## Когда не стоит использовать SpecBank

| Если вам нужно... | Лучше начать с... |
|---|---|
| Доверенный нативный парсер на Rust в том же процессе | Оставить нативный код на Rust, PyO3 или C-расширение напрямую |
| Скриптинг без C-компилятора и со встроенной безопасностью памяти | Lua, Starlark или QuickJS (SpecBank меняет удобство скриптов на ~1–2 мкс/эл. в целочисленном байткоде без GC, аллокаций и колбэков) |
| Произвольные импорты WASM, хост-функции или растущая память | Wasmtime напрямую (или Wasmtime + Git/CI, если обновления вносят только доверенные разработчики через PR) |
| Плагины общего назначения с HTTP, KV или диском | Extism или WebAssembly Component Model (WIT) |
| Декларативные политики доступа и допуска | Open Policy Agent (OPA) |
| Изоляция процессом ОС через ядро на каждый вызов | Дочерний процесс, seccomp или контейнер (`transport="ipc"` даёт отдельный процесс Wasmtime, но `fork`/`exec` на каждый вызов не сравнится с прогретым пакетом ~1–2 мкс/эл.) |
| Потоковый разбор или входы крупнее 128 КиБ | Потоковый парсер или отдельный сервис |

Почему в `v0.2.0` выбран автономный C99, а не `no_std` Rust? Один файл `.c` и заголовок `include/slot_abi.h` компилируются дважды за миллисекунды без графа крейтов, без `Cargo.lock` и с компактными промптами для слепой починки (оценка `no_std` Rust и Zig вынесена в [ROADMAP.md](ROADMAP.md)). Цена этого выбора реальна: внутри 1 МиБ гостевой памяти остаётся возможным неопределённое поведение C — выход за границу линейной памяти остановит слот ловушкой, но перезапись соседней гостевой переменной способна выдать правдоподобный неверный ответ.

## Модель угроз и ограничения

SpecBank считает автора кандидатского C99 недоверенным и опирается на один доверенный локальный хост для сборки, проверки, хранения и выдачи. Роли `OWNER`, `DOCTOR`, `WITNESS` и `HOST` разделены логически под одной учётной записью ОС, а не правами разных системных пользователей.

- Журнал `ledger.jsonl` связывает записи некриптографической хэш-цепочкой SHA-256 без ключа. Она ловит разрыв связей, оборванную последнюю строку и расхождение с `head.json`, но не защищает от согласованной обрезки хвоста или полной подмены каталога состояния локальным процессом с правами записи.
- Каталоги `hidden/` в этом репозитории открыты и служат учебными примерами. Приватные проверочные наборы нужно хранить вне публичного Git и вне промптов.
- Внешние эталоны (`--allow-external-oracle`) выполняются с правами локального интерпретатора хоста; проверяйте код таких скриптов перед включением.
- Опциональный локальный HTTP-сервер Mission Control (`specbank ui`, который никогда не запускается командами `eval`, `serve` или библиотекой `specbank_ffi`) слушает только `127.0.0.1`. Он проверяет заголовок `Host` на каждом маршруте, на `POST` требует совпадающий `Origin`, `Content-Type: application/json` и токен `X-SpecBank-Token` из CSPRNG ОС (`BCryptGenRandom` в Windows, `/dev/urandom` в Unix) с проверкой фиксированной длины без раннего выхода через `std::hint::black_box`, а также проверяет Fetch Metadata / `Referer`, задаёт строгий CSP и `X-Frame-Options: DENY`.

Перед запуском недоверенного кода кандидатов прочитайте полную [Модель угроз](docs/threat-model.md).

## Замеры производительности

Все цифры ниже — одиночные замеры на одном локальном хосте под Windows 11 (`os_build 10.0.26300`, `Intel(R) Core(TM) i5-14600K`, 20 логических CPU). Сборка и прогон выполнены на `rustc 1.100.0`, `clang 22.1.8`, Python `3.13.9` и Node `v24.22.3` скриптом [scripts/bench_readme.py](scripts/bench_readme.py), а хэши бинарников и корпусов зафиксированы в [benchmarks/results/v0.2.0-baseline.json](benchmarks/results/v0.2.0-baseline.json). На других машинах эти значения не воспроизводились.

### Сначала отрицательный результат: для `humanizer-ru` оставьте регулярку Python

Этот тест прогоняли на 200 синтетических фрагментах русской прозы под узкий 5-символьный набор [humanizer-ru v4.5.0](https://github.com/Vladimir-Human/humanizer-ru/tree/v4.5.0). В каждой из четырёх веток сделали по 20 прогонов в сбалансированном латинском квадрате 4×4. Скомпилированный `re.subn` в Python занял 0,155 мс по медиане и 0,277 мс по p95. Прогретый пакет SpecBank с `canary=OFF` уложился в 1,244 мс — в 8,05 раза медленнее `re.subn`, хотя и в 4,53 раза быстрее посимвольного цикла Python (5,631 мс). С включённой канарейкой `canary=ON` SpecBank занял 12,191 мс: в 2,17 раза медленнее даже посимвольного цикла и в 78,86 раза медленнее `re.subn`. Семь документированных крайних случаев Unicode при этом всё равно передаются обратно хосту (внутри этих 200 узких фрагментов возвратов в Python было 0). Адаптер оставлен выключенным по умолчанию (`default_off_recommended`): SpecBank имеет смысл ради проверяемых обновлений, а не чтобы обогнать движок регулярок CPython.

| Вариант (200 синтетических узких фрагментов, 20 прогонов на ветку) | Медиана, мс | p95, мс |
|---|---:|---:|
| Скомпилированный Python `re.subn` | 0,155 | 0,277 |
| Прогретый пакет SpecBank (`canary=OFF`) | 1,244 | 2,177 |
| Посимвольный цикл на Python | 5,631 | 8,807 |
| Прогретый пакет SpecBank (`canary=ON`) | 12,191 | 13,129 |

### Базовая задержка рантайма (`ru-price-normalizer`)

На 5 свежих процессах Python полный холодный старт — загрузка `ctypes`, `sb_open`, первая компиляция `Slot::load` в Cranelift JIT и первый вызов `F` — дал медиану 18,055 мс (минимум 17,354 мс, максимум 18,816 мс). Один первый `eval` с JIT без открытия занял 15,113 мс по медиане (от 14,226 до 15,727 мс). Пяти запусков хватает для оценки цены старта, но недостаточно для хвостового p95.

Таблица ниже показывает прогретые парные прогоны ABBA в микросекундах на элемент (медиана / p95 по правилу ближайшего ранга). Для `batch = 1` (60 прогонов на сторону) дана задержка одиночного вызова. Для `batch = 1000` на 16 прогонах на сторону приведено амортизированное время на элемент — время всего пакета, делённое на 1000, а не p95 одиночного запроса. Например, Node IPC в `W`-режиме с `canary=OFF` даёт 1,08 / 1,51 мкс/эл. амортизированно (`1510,5 мкс` p95 всего пакета), тогда как одиночный p95 составляет 133,3 мкс.

| Клиент | Пакет | F (`canary=ON`) | W (`canary=ON`) | F (`canary=OFF`) | W (`canary=OFF`) |
|---|---:|---:|---:|---:|---:|
| Python FFI | 1 | 136,65 / 147,7 | 137,8 / 152,3 | 28,0 / 30,7 | 29,55 / 34,0 |
| Python FFI | 1000 (аморт.) | 139,2 / 153,8 | 56,4 / 57,9 | 26,3 / 28,3 | 2,11 / 2,78 |
| Python IPC | 1 | 169,75 / 273,9 | 170,75 / 224,9 | 49,5 / 82,2 | 51,2 / 79,9 |
| Python IPC | 1000 (аморт.) | 135,3 / 137,4 | 56,5 / 63,8 | 26,8 / 28,3 | 2,20 / 2,38 |
| Node IPC | 1 | 214,95 / 268,0 | 214,4 / 262,6 | 62,9 / 131,3 | 71,35 / 133,3 |
| Node IPC | 1000 (аморт.) | 158,6 / 178,0 | 60,1 / 67,7 | 27,6 / 30,5 | 1,08 / 1,51 |

### Каталожная нагрузка (`ru-unit-shrinkflation`, 1000 названий)

В двух отдельных парных прогретых замерах по 20 прогонов на сторону адаптер показал 1000 из 1000 совпадений по значениям и порядку ключей и ноль аварийных возвратов в Python. При этом 50 из 1000 многоспановых названий по политике перенаправляются в Python ради точного `math.isclose` в float64. С `canary=OFF` гибридный прогретый пакет SpecBank — вместе с предварительной NFKC-нормализацией в Python, этими 50 перенаправленными названиями и декодированием — уложился в 9,720 мс по медиане и 14,798 мс по p95 (`9,72 мкс/назв.`). Парная регулярка на чистом Python заняла 16,874 мс по медиане и 24,543 мс по p95, так что пакетный режим оказался в 1,74 раза быстрее. С `canary=ON` заполнение 256 КиБ буфера `slot_out_buf` и проверка хвоста на каждом названии подняли время SpecBank до 65,727 мс по медиане и 75,599 мс по p95. Парный замер Python занял 16,531 мс по медиане и 22,585 мс по p95, так что SpecBank оказался в 3,98 раза медленнее (`0,25×`).

Ускорение относится только к прогретому `eval_batch(..., warm=True, canary=False)`. Одиночный вызов `sb.eval("ru-unit-shrinkflation", title)` на 40 прогонах занял 1113,25 мкс по медиане и 1541,1 мкс по p95 с `canary=OFF`. С включённой канарейкой `canary=ON` одиночный вызов дал 1194,4 мкс по медиане и 1672,4 мкс по p95 против 16,874 мкс/назв. в пакетном Python; кэширование метаданных пользовательских пилотов запланировано на `v0.3.0`. Эти прогоны не включают запуск процесса и JIT Cranelift и не сравнивают SpecBank с нативным Rust (PyO3) или C-расширениями. Подробности и методика лежат в [docs/benchmarks.md](docs/benchmarks.md) и в сыром файле [benchmarks/results/v0.2.0-baseline.json](benchmarks/results/v0.2.0-baseline.json).

## Веб-консоль Mission Control UI v2

Локальный HTTP-сервер опционален и никогда не поднимается сам при `specbank eval`, `specbank serve` или работе через `specbank_ffi`. Запустите его явно на временном каталоге состояния командой `specbank --state ./demo-state ui` — по умолчанию он слушает `127.0.0.1:7317`, а из корня сборки используйте `./target/release/specbank` или `.\target\release\specbank.exe`. Через интерфейс можно смотреть статус пилотов, сравнивать исходники `Bank A` и `Bank B`, сверять выходы и расход инструкций рядом, выгружать очищенные отчёты JSON/Markdown и выполнять действия управления (`init`, `fault`, `attack`, `stage`, `heal`, `witness`, `rollback`) под `StateLock`.

![Панель Mission Control со статусом активного и запасного банков](docs/assets/ui-deck.png)

![Сравнение Bank A и Bank B в Mission Control с разницей выходов и инструкций](docs/assets/ui-diff.png)

## Поддерживаемые платформы

| Платформа | Готовый архив | Покрытие в CI |
|---|---|---|
| Windows x64 | `specbank-v0.2.1-x86_64-pc-windows-msvc.zip` | Обязательно |
| Linux x64 | `specbank-v0.2.1-x86_64-unknown-linux-gnu.tar.gz` | Обязательно |
| macOS | Сборка из исходников (Rust `>= 1.97.0` + Homebrew LLVM `>= 20`) | В CI не тестируется |

## Как собирался проект

Часть реализации, тестов и документации готовили с помощью ИИ-ассистентов. Локально каждый проверенный кандидат проходит две изолированные сборки `clang` со сверкой SHA-256, статический аудит WebAssembly и ступени `G1`–`G4`. Отдельно CI этого репозитория прогоняет негативные атаки, наборы тестов для C, Python и Node SDK и дымовые проверки релизных архивов для Windows и Linux — сверяйте поведение по [workflow CI](https://github.com/Vladimir-Human/spec-bank/actions/workflows/ci.yml) и [замерам](docs/benchmarks.md), не принимая текст на веру.

## Документация и ссылки

- [Архитектура, ABI v1, CLI и руководство по встраиванию](docs/architecture.md)
- [Модель угроз и границы применимости](docs/threat-model.md)
- [Замеры и воспроизводимая методика](docs/benchmarks.md)
- [Задача на проектирование: какой парсер ответит следующим?](challenges/01-which-bank.md) · [План развития](ROADMAP.md)
- [Опциональный цикл слепой починки (`stage` / `ingest-dot` / `dot-harness`)](docs/integrations/dot-self-healing.md)
- [История изменений](CHANGELOG.md) · [Заметки к релизу v0.2.1](docs/releases/RELEASE_NOTES_v0.2.1.md) · [Политика безопасности](SECURITY.md) · [Руководство для контрибьюторов](CONTRIBUTING.md) · [Сторонние лицензии](THIRD_PARTY_NOTICES.md) · [Лицензия MIT](LICENSE)

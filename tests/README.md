# Тесты nfq2

Набор проверок для слоя C, слоя Lua и слоя shell. Всё запускается без root, без nfqueue и без
сети. Реальный обход блокировок отсюда не проверяется - единственная настоящая проверка это
`blockcheck2.sh` на реально заблокированной сети (см. «Ограничения»).

## Запуск

```sh
tests/run.sh                 # C юнит-тесты (asan+ubsan), Lua тесты стратегий, shell тесты
tests/run.sh unit            # только C. Аналогично: lua, shell
BENCH=1 SAN=0 tests/run.sh   # добавить микро-бенчмарки (с санитайзерами тайминги врать будут)
```

C-тесты собираются своим Makefile, отдельно от основного:

```sh
make -C tests                # сборка
make -C tests SAN=1          # asan + ubsan
make -C tests TREE=/path/nfq2 BUILD=build-base   # собрать эти же тесты против другого дерева
```

Каждый тест включает проверяемый `.c` файл напрямую, чтобы видеть `static` функции. Поэтому
`nfqws.o` не линкуется никогда: в нём `main()` и `struct params`, которые тесты определяют сами.
`unit_nfqws` линкует `nfqws.c` с `-Dmain=nfqws_main_unused`.

## A/B против master

Тесты осмысленны ровно в той мере, в какой они падают на немодифицированном коде. Это проверяется
так (нужно отдельное checkout master и собранный в нём `nfqws2`):

```sh
TREE=/path/zapret2-master/nfq2 BASE=/path/zapret2-master NFQWS2=/path/zapret2-master/nfq2/nfqws2 \
	tests/run.sh
```

Что получается на `origin/master` (2026-12-10):

| тест | на master | что чинит |
|---|---|---|
| `unit_desync` | asan `heap-buffer-overflow`, DNS короткой длины | чтение за концом пакета (#382) |
| `unit_protocol` | asan `heap-buffer-overflow`, TLSMod на коротком record | то же |
| `unit_lua` | `PANIC: unprotected error in call to Lua API` | сборка заголовков из dissect-таблицы бросала ошибку вне `lua_pcall` и вешала демон (#372) |
| `unit_instances` | NA - не собирается, в `struct func_list` нет поля `instance` | имя инстанса считается один раз при сборке профиля (#379) |
| `unit_nfqws` | NA - нет кеша ifindex | кеш `ifindex -> имя интерфейса` вместо `ioctl` на пакет (#378) |
| `lua_strategy` | состояние `wssize_fixer` лежит плоским ключом и делится всеми инстансами функции | состояние per-instance (#371) |
| `shell` blockcheck2 | `eval` выполняет текст, который только печатается; имя хоста попадает в имя переменной | экранирование в `report_append`, санитайз в `mdig_vars` |
| `shell` create_ipset | строка списка может выйти из блока `add element` в `nft`; строка с отступом теряет адрес | фильтр строк списка (#374) |
| `shell` init.d | `. "$ZAPRET_CONFIG"` без проверки файла: в ash/dash скрипт умирает целиком, `zapret2 start` не делает ничего | guard на существование конфига |

`unit_pools` и `unit_helpers` проходят на обоих деревьях: это страховка от изменения поведения, а
не доказательство фикса.

## Бенчмарки

Мерялось на x86-64 (native), не на MT7621. Числы - отношение путей внутри одного запуска, абсолютные
наносекунды между запусками гуляют в 2-3 раза.

| что | patched | master | эффект |
|---|---|---|---|
| `ipcache4Key` на ключ | 7.9 ns | 23.1 ns | ~2.9x (snprintf против ограниченного memcpy) |
| имя инстанса на пакет/функцию | 0.4 ns | 66.9 ns | копия готовой строки вместо snprintf |
| `ifname_by_index` на пакет | 6.2 ns | 888 ns | попадание в кеш против `SIOCGIFNAME` |
| `plan_instance_execute_preapplied`, вызов стратегии, JIT on | 317-321 ns | 350-360 ns | ~9% |
| то же, JIT off (интерпретатор: первые пакеты соединения, прерванные трейсы) | 507 ns | 546-568 ns | ~8% |
| то же, несовпадение payload-фильтра, JIT off | 404-438 ns | 476-479 ns | ~11% |

Про строки отладки (#383): выигрыш по памяти **не измерим** таким способом. `collectgarbage("count")`
в LuaJIT не показывает аллокации от конкатенации - короткие строки интернируются, а аллокации
поглощаются оптимизацией `sink` (проверено: цикл с конкатенацией 100-символьной строки даёт 0 Б/итер
и с конкатенацией, и без). Видно только время: ~10% на пути интерпретатора, ~0 при работающем JIT,
где конкатенация фузится. Формулировка «меньше мусора» для LuaJIT подтверждений не имеет.

## Ограничения

- Нет root, нет `nfqueue`, нет заблокированной сети. Не проверяется: что атаки обходят блокировку,
  поведение `nfq_cb` на живом трафике, `blockcheck2.sh`, Windows, роутеры.
- `lua/zapret-tests.lua` (штатные тесты C-хелперов) отсюда не проходят целиком: `test_rawsend`
  требует raw-сокет. Падает одинаково на patched и на master - это среда, не регрессия.
- Shell-тесты берут функции из скриптов `sed`-ом по имени. Если функция переименована, тест
  молча ничего не проверяет - он это и покажет (пустой вывод = падение проверки).
- В `lua_strategy` функции C (`dissect`, `reconstruct_dissect`, `DLOG`) подменяются заглушками там,
  где нужен настоящий пакет.

## Файлы

| файл | что проверяет |
|---|---|
| `unit_pools.c` | побайтовое совпадение `ipcache4Key`/`ipcache6Key` с эталоном на `snprintf`, roundtrip ключа |
| `unit_desync.c` | DNS длиной 0..11 байт (asan), кеш hostname по валидной A-записи, обрезка имени |
| `unit_protocol.c` | TLSMod на 11/43-байтовых record, переполнение session-id, валидный ClientHello без изменений |
| `unit_helpers.c` | `ipv6_addr_is_zero` во всех 16 позициях |
| `unit_lua.c` | пути ошибок `lua_reconstruct_*` не бросают ошибку и оставляют стек сбалансированным; `lua_push_ctrack` с `LUA_NOREF`; `lua_instance_cutoff_check` с отпущенной ссылкой |
| `unit_instances.c` | имена инстансов совпадают с `desync_instance()` побайтно |
| `unit_nfqws.c` | кеш ifindex: попадание, промах, отсутствие кеша на ошибке, инвалидация, вытеснение |
| `lua/zapret-strategy-tests.lua` | `wssize_fixer` per-instance, `automate_state_key`/`automate_conn_record`, DROP в `ippxor`, гейтинг строк отладки, бенчмарк диспетчера |
| `shell-tests.sh` | `report_append`/`mdig_vars` (bash, dash, busybox ash), `nfset_get_script_multi`, guard конфига в init.d |
| `run.sh` | сборка + прогон всего, режим A/B |

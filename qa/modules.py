"""Перечень модулей закреплённого R2O и их соответствий в R2W."""
import subprocess
import sys
import tomllib
from fnmatch import fnmatchcase
from pathlib import Path

root = Path(__file__).resolve().parents[1]
pin = tomllib.loads((root / "engine/Cargo.toml").read_text(encoding="utf-8"))["dependencies"]["r2o-core"]["rev"]
names = subprocess.check_output(
    ["git", "-C", sys.argv[1], "ls-tree", "-r", "--name-only", pin, "crates", "vendor"],
    text=True,
).splitlines()
files = [name for name in names if name.endswith(".rs") and "/src/" in name and name.split("/")[2] == "src"]
left = set(files)
rows = []
groups = [
    ("core", "cidr", "Общая библиотека", "engine/src/exclusions.rs", "Индекс IP, IPv4/IPv6 CIDR, доменов и поддоменов. Разметка совместима с прежним списком адресов Windows."),
    ("core", "cpu", "Платформа", "desktop/src/resources.rs", "Системные времена Windows и снимки процессов панели и службы."),
    ("core", "rci", "Платформа", "service/src/network.rs", "Windows получает состояние интерфейсов через IP Helper. Доступ к Keenetic RCI не требуется."),
    ("panel", "exclusions", "Адаптер", "desktop/src/exclusion_files.rs", "Редактор, TXT, добавление из коробки и согласование версии списка. Российская база роутера отдельно не загружается."),
    ("panel", "policies", "Платформа", "service/src/network.rs", "Состояние локальной сети определяется в Windows. Политики Keenetic не управляют компьютером."),
    ("panel", "cpu_history", "Адаптер", "desktop/src/resources.rs", "История CPU и памяти в панели Windows, до 5760 архивных точек."),
    ("panel", "diagnostic_export", "Адаптер", "desktop/src/diagnostics.rs", "Ограниченный JSON без имён и адресов. Доступен последний снимок при задержке IPC."),
    ("datapath", "diagnostic_evidence/video", "Частично", "desktop/src/diagnostics.rs", "По именованным видеоузлам видны локальные отказы QUIC, ответы TLS и тайм-ауты. Нет полного журнала байтов видеопотока."),
    ("telegram", "system_dns", "Платформа", "service/src/telegram/policy.rs", "Адреса маршрута разрешаются в Windows. Отдельный DNS-сервис не устанавливается."),
    ("controller", "catalog", "Адаптер", "engine/src/boxes.rs", "Отпечатки, совместимость, перенос привязки и идентификаторы хранятся в каталоге Windows."),
    ("controller", "r2o_volume", "Перенесено", "engine/src/r2o_volume.rs", "Исходный верификатор R2O. Адаптер Windows подаёт наблюдения за ответами HTTP без расшифровки TLS."),
    ("telegram", "cf_h2*", "Адаптер", "service/src/telegram/cf_h2.rs", "HTTP/2 через локальный SOCKS5, проверка resPQ, ограничение очереди, восстановление и контроль простоя. DNS системный."),
    ("telegram", "memory_budget", "Адаптер", "service/src/telegram/memory_budget.rs", "Резервирование и возврат памяти буферов HTTP/2."),
    ("core", "addr control packet tls quic stun http_response meta dns plan plan/apply plan_text wire", "Общая библиотека", "engine/src/path.rs", "Вызовы парсеров и исполнения. Сравнение решений в qa/replay.rs."),
    ("core", "h3 httpup raw_flow quic_ranges quic_snapshot udp_plan", "Частично", "engine/src/discovery.rs", "Доступность функции в библиотеке не означает наличие активного H3-клиента, RAW-зонда или всех операций плана."),
    ("core", "telegram_cf telegram_mtproto", "Адаптер", "service/src/tg_check.rs", "Собственная проверка DC через SOCKS5 и разбор с помощью библиотеки прокси."),
    ("core", "process_diagnostics memory_diagnostics error_text lib random", "Платформа", "desktop/src/resources.rs", "Метрики процессов через Windows API. Служебные функции входят в зависимость."),
    ("controller", "saved_state portable_atomic network_scope", "Адаптер", "engine/src/win.rs", "Своё хранилище с областью действия по сети и интерфейсу. Обмен каталогом с роутером отсутствует."),
    ("controller", "domain", "Перенос", "engine/src/domain.rs", "Нормализация и регистрируемые зоны по 10 334 правилам PSL. Данные и функции сверяются с R2O."),
    ("controller", "discovery/outcomes/client", "Адаптер", "engine/src/path/client_tls.rs", "Уровни доказательства, владелец, смена ревизии, отзыв и восстановление. WinDivert не сообщает все потери."),
    ("controller", "discovery/outcomes discovery/outcomes/*", "Частично", "engine/src/learning.rs", "Воспроизведены стоимость и старение. Агрегаты для произвольных рецептов отсутствуют."),
    ("controller", "groups", "Перенос", "engine/src/domain_state/groups.rs", "Группы по наблюдениям, исключения и восстановление. Источники измерений TLS и область сети задаёт адаптер Windows."),
    ("controller", "discovery discovery/* compose tcp_order tcp_order_live tcp_profile", "Частично", "engine/src/discovery.rs", "Фиксированные исполнимые планы, выбор из каталога, повторные попытки, история. Синтез параметров ограничен."),
    ("controller", "voice_*", "Частично", "engine/src/path/voice.rs", "Действующая пара сокетов, IP Discovery, STUN, RTP. Серия активных измерений и стрим отдельно не реализованы."),
    ("controller", "diagnostics diagnostics/* live now_ms sched_log", "Адаптер", "service/src/main.rs", "Локальные снимки состояния и журнал. Нет полной телеметрии роутера."),
    ("controller", "classify* detect_cli ask hello ech trigger", "Частично", "engine/src/path.rs", "Разбор реального клиентского обмена. Профили ECH и все вердикты контроллера не перенесены."),
    ("controller", "https_probe initial_https_recovery r2o_fallback r2o_tls response tls12 verify http_search", "Частично", "engine/src/path/followup.rs", "Отдельная проверка прямого TLS на наблюдавшейся цели и проверка HTTP. Без доказательства Finished и входа в аккаунт."),
    ("controller", "quic_* r2o_quic_*", "Частично", "engine/src/path.rs", "Обработка Initial и сверка CID. Нет активной проверки страницы HTTP/3 внутри движка."),
    ("controller", "r2o_resource* r2o_rx_volume r2o_late_rx recv_ttl", "Пробел", "engine/src/path.rs", "Нет полной оценки выдачи ресурса, позднего ответа и объёма загрузки."),
    ("controller", "geneva* raw_*", "Пробел", "engine/src/discovery.rs", "Нет компилятора произвольных стратегий или активного RAW-поиска."),
    ("controller", "meta_protection", "Адаптер", "engine/src/protector.rs", "Проверка точного имени и семейства адресов через Windows."),
    ("controller", "fetch bin/* lib main", "Платформа", "service/src/main.rs", "Локальная служба и переносной процесс вместо набора CLI роутера."),
    ("datapath", "platform platform/* nfqueue netlink proc_nat conntrack r2o_conntrack_gate r2o_route* raw raw_discovery r2o_icmp_guard", "Платформа", "service/src/divert.rs", "WinDivert NETWORK на ПК. Управления Linux, NAT для клиентов LAN и RAW-инъекций контроллера нет."),
    ("datapath", "client_tls tcp_state tls_record* early_tcp http_*", "Частично", "engine/src/path.rs", "Различаются ACK, ServerHello, Alert, закрытие и полный HTTP. Ограничения фильтра для разрезанных ответов TLS."),
    ("datapath", "r2o_voice", "Частично", "engine/src/path/rtp.rs", "Парсер и прогресс последовательности общие. Учёт сеансов выполнен в voice.rs."),
    ("datapath", "r2o_quic r2o_udp_*", "Частично", "engine/src/path.rs", "Отдельные CID и ограниченная сборка Initial без удержания всего UDP-сеанса."),
    ("datapath", "scheduler", "Частично", "service/src/divert/pacing.rs", "128 ожидающих пакетов. Срок отправки на запрос IP Discovery, перед закрытием очередь опустошается. Общая очередь планов отсутствует."),
    ("datapath", "engine capture flow_capacity hold", "Частично", "service/src/divert.rs", "Раздельный перехват и наблюдение. Отсутствует управление NFQUEUE."),
    ("datapath", "flow_journal diagnostic_evidence error_text reason_stats session_stats control lib main", "Адаптер", "engine/src/lib.rs", "Отдельная схема IPC и ограниченная история Windows."),
    ("manager", "config install install/* space main lib", "Платформа", "desktop/src/portable.rs", "Один EXE и дополнительная установка через NSIS. Проверка жизненного цикла в tests/portable.ps1."),
    ("manager", "update update/*", "Частично", "desktop/src/update.rs", "Подписанная версия и описание. Установка по отдельной команде. Portable заменяется вручную."),
    ("panel", "cli lib main process_memory remote_access server telegram_proxy", "Частично", "desktop/src/main.rs", "Локальная панель Rust + Slint, системный трей и команды IPC. Нет удалённого входа и настроек администратора роутера."),
    ("telegram", "response_observer stats health diagnostics dc_discovery dc_map crypto", "Частично", "service/src/telegram/response.rs", "Контроль ответа WSS и диагностических запросов. Прямой TCP учитывается отдельно."),
    ("telegram", "upstream ws_client* cf_domain_pool default_domains* routing outbound/*", "Частично", "service/src/telegram/policy.rs", "CFWorker, HTTP/2 для медиа DC1–DC5, CFProxy WSS и разрешённый резерв TCP. Очередь зон учитывает DC и класс трафика. Доступны свои домены и встроенный список без фонового обновления."),
    ("telegram", "meta_* list_update", "Частично", "service/src/protector.rs", "Проверка A и AAAA, собственный кеш. Динамического обновления списков и dnsmasq нет."),
    ("telegram", "cf_proxy_doh doh_wire transparent*", "Пробел", "service/src/telegram.rs", "Системный DNS Windows и локальный SOCKS5. Прозрачный прокси роутера отсутствует."),
    ("telegram", "bridge cli config identity lib limits main runtime server splitter*", "Адаптер", "service/src/telegram.rs", "Локальный сервер SOCKS5 из vendor. Без CLI и лимитов памяти роутера."),
]


def add(title, selected, status, target, note):
    if not selected:
        raise ValueError(title)
    left.difference_update(selected)
    if target and not (root / target).is_file():
        raise FileNotFoundError(target)
    link = f"[`{target}`](../{target})" if target else "—"
    rows.append(f"| {title} | {len(selected)} | {status} | {link} | {note} |")


add("WARP, включая интеграции в других пакетах", [p for p in files if "warp" in p], "Исключено", "", "По условиям переноса.")
add("Отдельные модули DNS", [p for p in files if "/src/dns_" in p], "Исключено", "", "Разбор адресных записей нужен Meta Protector.")
for crate, patterns, state, target, evidence in groups:
    base = f"crates/r2o-{crate}/src/"
    selected = sorted(p for p in left if p.startswith(base) and
                      any(fnmatchcase(p[len(base):-3], pat) for pat in patterns.split()))
    label = ", ".join(f"`{p[len(base):-3]}`" for p in selected)
    add(f"**{crate}** {label}", selected, state, target, evidence)
for dep in ["quinn", "quinn-proto", "rustls", "tg-ws-proxy-rs"]:
    tg = dep == "tg-ws-proxy-rs"
    add(f"vendor/{dep}", [p for p in left if p.startswith(f"vendor/{dep}/src/")],
        "Общая зависимость" if tg else "Отличается", "service/Cargo.toml" if tg else "Cargo.lock",
        "Включён режим SOCKS5 с RouterPolicy." if tg else "Патч из дерева vendor R2O напрямую не подключается.")
if left:
    raise SystemExit("Нужна сверка новых модулей\n" + "\n".join(sorted(left)))
intro = f"""# Карта исходников R2O и R2W

[Ревизия R2O](https://github.com/t0fox/r2o/tree/{pin}) · [Сценарии и проверки](parity.md)

В таблице учтены {len(files)} файлов Rust в каталогах `crates/*/src` и `vendor/*/src`, включая тестовые модули. Имена в первой колонке даны относительно `crates/r2o-<пакет>/src` без расширения. Сторонние библиотеки сгруппированы по пакету. Ссылки указывают на точку интеграции или ближайший аналог. Покрытие списка файлов не доказывает тождество функций.

Для обновления выполните `python qa/modules.py ../r2o`. Если в закреплённой версии остались файлы вне групп или исчезла точка интеграции, проверка завершится с ошибкой. Ресурсы панели и ключи проверяет `qa/compare_upstream.py`.

| Пакет и модули R2O | Файлов | Состояние | R2W | Что реализовано и где граница |
| --- | ---: | --- | --- | --- |
"""
(root / "docs/modules.md").write_text(intro + "\n".join(rows) + "\n", encoding="utf-8", newline="\n")
print("Сопоставлено файлов", len(files))

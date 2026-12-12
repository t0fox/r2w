// Адаптировано из t0fox/r2o, crates/r2o-panel/assets/panel.js, 8f26f4749e622b2385fca4b9c66fca4da0abee76.
// AGPL-3.0. Синхронизируем разметку, роли таблиц для доступности и классы с R2O.
// Windows хранит последнюю подтверждённую привязку без счётчика побед.
(function () {
  "use strict";
  var SVG = "http://www.w3.org/2000/svg";
  var SHAPES = {
    0: "", 1: "TLS 1.3", 2: "TLS 1.2", 3: "QUIC", 4: "любая форма", 5: "голос",
    6: "TLS 1.3 + ECH", 7: "HTTP", 8: "TLS 1.3 без TCP-меток", 9: "TLS 1.2 без TCP-меток",
    10: "TLS 1.3 + ECH без TCP-меток", 11: "TLS 1.3 с TCP-метками", 12: "TLS 1.2 с TCP-метками",
    13: "TLS 1.3 + ECH с TCP-метками", 14: "DNS-проба", 15: "DNS/TCP"
  };
  function plural(n, one, few, many) {
    var m10 = n % 10, m100 = n % 100;
    if (m10 === 1 && m100 !== 11) return one;
    if (m10 >= 2 && m10 <= 4 && (m100 < 12 || m100 > 14)) return few;
    return many;
  }
  function count(n, one, few, many) { return n + " " + plural(n, one, few, many); }
  function num(v) { return typeof v === "number" && isFinite(v) ? v : null; }
  function list(v) { return Array.isArray(v) ? v : []; }
  function str(v) { return v === undefined || v === null ? "" : String(v); }
  function shapeLabel(shape, transport) {
    if (shape === 254) return "TLS 1.3 GREASE";
    var s = SHAPES[shape];
    if (s) return s;
    if (transport === 17) return "UDP";
    if (transport === 6) return "TCP";
    return "протокол не указан";
  }
  function familyLabel(f) { return f === 6 ? "IPv6" : f === 4 ? "IPv4" : "IP?"; }
  function targetLabel(t) {
    if (t === "@discord-voice") return "Голос Discord";
    return str(t) || "цель без имени";
  }
  function parseTime(iso) {
    var t = Date.parse(iso);
    return isFinite(t) && t > 86400000 ? t : null;
  }
  function duration(ms) {
    var s = Math.max(0, Math.floor(ms / 1000));
    if (s < 60) return s + " с";
    var m = Math.floor(s / 60);
    if (m < 60) return m + " мин " + (s % 60 < 10 ? "0" : "") + (s % 60) + " с";
    var h = Math.floor(m / 60);
    if (h < 48) return h + " ч " + (m % 60) + " мин";
    return Math.floor(h / 24) + " дн " + (h % 24) + " ч";
  }
  function ago(ms) {
    if (ms < 45000) return "только что";
    return duration(ms).replace(/ \d+ с$/, "").replace(/ 0 (мин|ч)$/, "") + " назад";
  }
  function localTime(t) {
    try {
      return new Date(t).toLocaleString("ru-RU", { day: "numeric", month: "short", hour: "2-digit", minute: "2-digit" });
    } catch (e) { return new Date(t).toISOString(); }
  }
  function planGist(text) {
    var skip = { "r2o-plan": 1, id: 1, proto: 1, payload: 1, wire: 1, input: 1 };
    return str(text).split("\n").map(function (line) { return line.trim(); }).filter(function (line) {
      return line && !skip[line.split(/\s+/)[0]];
    }).map(function (line) {
      var parts = line.split(/\s+/);
      return parts.length > 3 ? parts.slice(0, 3).join(" ") + "…" : line;
    }).join(" · ");
  }
  function planShort(text) {
    return str(text).split(/\r?\n/).map(function (line) {
      var parts = line.trim().split(/\s+/), op = parts[0], a = parts[1], b = parts[2];
      switch (op) {
        case "segment": return "сегмент " + a;
        case "payload-pad64": case "payload-pad": return "блок №" + a + " · " + b + " Б";
        case "seqovl": return "перекрытие №" + (a || "?").replace("payload=", "");
        case "split": return a === "sni_middle" ? "разрез SNI" : "разрез " + (a || "");
        case "fake": return "ложный №" + (a || "?").replace("payload=", "");
        case "poison": return "порча " + (b || "");
        case "order": return a==="forward"?"прямой порядок":a==="reverse"?"обратный порядок":"порядок " + (a || "");
        case "settle": return "пауза " + planMicros(a);
        case "pace": case "delay": return "шаг " + planMicros(a);
        default: return "";
      }
    }).filter(Boolean);
  }
  function planMicros(value) {
    var n = Number(value);
    if (!isFinite(n)) return str(value) + " мкс";
    return n >= 1000 ? (n / 1000).toLocaleString("ru-RU", { maximumFractionDigits: 3 }) + " мс" : n + " мкс";
  }
  function describePlan(text) {
    var anchors = { sni_middle: "середины имени сервера (SNI)", sni_start: "начала имени сервера",
      sni_end: "конца имени сервера", hello_middle: "середины приветствия", record_end: "конца записи", payload_start: "начала данных" };
    var place = { "place=before": "перед разрезом", "place=between": "между сегментами", "place=after": "после разреза" };
    return str(text).split(/\r?\n/).map(function (line) {
      var parts = line.trim().split(/\s+/), op = parts[0], a = parts[1], b = parts[2];
      switch (op) {
        case "": case "r2o-plan": case "d2k-plan": case "id": case "proto": case "wire": case "input": case "payload": return "";
        case "Direct": return "Запрос передан без изменений.";
        case "quicsplit": return "Разделение начального пакета QUIC.";
        case "segment": return "Задаёт размер TCP-сегмента " + a + " байт: TLS-запись делится на части, которые фильтр трафика должен собрать заново, а не прочитать одной сигнатурой.";
        case "settle": return "Пауза " + planMicros(a) + " перед продолжением: даёт стеку и фильтру трафика по-разному обработать уже отправленные сегменты.";
        case "pace": case "delay": return (op === "pace" ? "Пауза между отправками" : "Задержка отправки") + " " + planMicros(a) + ": разносит сегменты по времени, чтобы фильтр трафика не склеил их в один поток.";
        case "split":
          if (a === "sni_middle" && Number(b) === 0) return "Делит TLS-приветствие в середине имени сервера (SNI): сигнатура фильтра трафика не помещается в один TCP-сегмент.";
          return "Делит данные относительно " + (anchors[a] || a) + " со смещением " + b + " байт, чтобы сигнатура фильтра трафика пересекала границу сегментов.";
        case "payload-pad64": case "payload-pad":
          var fill = parts[3];
          var padded = "Добавляет блок №" + a + " длиной " + b + " байт";
          if (fill !== undefined) padded += " с заполнителем " + fill;
          if (parts[4]) padded += ", " + (op === "payload-pad64" ? "base64" : "hex") + "-префикс";
          return padded + ": меняет длину и границы TLS-записи, чтобы обойти фильтр трафика по размеру или смещению.";
        case "seqovl":
          return "Перекрывает TCP-последовательность полезной нагрузкой №" + (parts[1] || "?").replace("payload=", "") + ": фильтр трафика и сервер могут собрать разные данные — классический desync.";
        case "fake":
          var fake = "Добавляет ложный сегмент из блока №" + (parts[1] || "?").replace("payload=", "");
          if (parts[3]) fake += ", повторов " + parts[3].replace("repeats=", "");
          if (parts[5] && place[parts[5]]) fake += ", " + place[parts[5]];
          return fake + ": фильтр трафика может принять его за начало потока, а сервер отбросить.";
        case "poison":
          var flags = parts.slice(2).filter(function (value) { return value.indexOf("=") < 0; });
          var known = { badsum: "неверная контрольная сумма", tcpts: "сдвиг TCP timestamp", ipidzero: "нулевой IP ID", md5: "подмена MD5", tsup: "timestamp вверх" };
          var names = flags.map(function (value) { return known[value] || value; });
          return "Портит служебные поля ложного пакета №" + a + (names.length ? ": " + names.join(", ") : "") + ", чтобы фильтр трафика отбросил его иначе, чем сервер.";
        case "payload-slice": return "Берёт фрагмент блока №" + b + ": смещение " + parts[3] + ", длина " + parts[4] + " — для несимметричной пересборки.";
        case "oob": return "Добавляет внеполосные данные TCP: часть стека может их проигнорировать, а фильтр трафика — учесть.";
        case "ipfrag": return "Разбивает IP-пакет на фрагменты: фильтр трафика должен собрать их заново, иначе сигнатура не совпадёт.";
        case "quicsplit": return "Делит начальные данные QUIC между пакетами, чтобы сигнатура не читалась целиком.";
        case "quicdeny": return "Блокирует попытку соединения по QUIC, чтобы клиент перешёл на TCP.";
        case "udplen": return "Меняет длину UDP-пакета, чтобы сбить разбор длины у фильтра трафика.";
        case "guard": if (a === "rst_alien") return "Включает защиту от посторонних пакетов сброса TCP: отбрасывает RST, не принадлежащие потоку."; break;
        case "scope": return "Ограничивает план точным адресом и именем из строки scope.";
        case "order":
          if (a === "forward" || a === "reverse") return "Отправляет сегменты в " + (a === "forward" ? "прямом" : "обратном") + " порядке: сервер собирает поток, а фильтр трафика видит другой порядок.";
          if (a) return "Отправляет сегменты в порядке " + a + ".";
          break;
      }
      return "Дополнительная директива «" + op + "». Параметры указаны в исходном плане.";
    }).filter(Boolean);
  }
  function planExplanation(doc, text) {
    var lines = describePlan(text);
    if (!lines.length) return null;
    var panel = el(doc, "div", "plan-explanation");
    var steps = el(doc, "ul");
    lines.forEach(function (line) { steps.appendChild(el(doc, "li", "", line)); });
    add(panel, el(doc, "strong", "", "Как работает план"));
    add(panel, el(doc, "p", "plan-note", "Фильтр трафика — промежуточная система, которая анализирует соединения и может их блокировать."));
    add(panel, steps);
    return panel;
  }
  function el(doc, tag, cls, text) {
    var n = doc.createElement(tag);
    if (cls) n.className = cls;
    if (text !== undefined && text !== null) n.textContent = String(text);
    return n;
  }
  function add(parent) {
    for (var i = 1; i < arguments.length; i++) {
      var c = arguments[i];
      if (c === null || c === undefined || c === false) continue;
      parent.appendChild(typeof c === "string" ? parent.ownerDocument.createTextNode(c) : c);
    }
    return parent;
  }
  function tag(doc, text, tone) {
    var t = el(doc, "span", "tag", text);
    if (tone) t.setAttribute("data-tone", tone);
    return t;
  }
  function svgEl(doc, tag, attrs, cls) {
    var n = doc.createElementNS(SVG, tag);
    for (var k in attrs) n.setAttribute(k, attrs[k]);
    if (cls) n.setAttribute("class", cls);
    return n;
  }
  function boxFacts(binds) {
    var protos = {}, v6 = false, recheck = 0, off = 0;
    binds.forEach(function (bd) {
      protos[shapeLabel(bd.shape, bd.transport)] = true;
      if (bd.family === 6) v6 = true;
      if (bd.recheck) recheck++;
      if (bd.enabled === false) off++;
    });
    return { protos: Object.keys(protos), v6: v6, recheck: recheck, off: off };
  }
  function catalogGlyph(doc, className, symbol) {
    var glyph = el(doc, "span", className);
    glyph.setAttribute("aria-hidden", "true");
    var svg = svgEl(doc, "svg", { viewBox: "0 0 24 24" });
    svg.appendChild(svgEl(doc, "use", { href: "#" + symbol }));
    glyph.appendChild(svg);
    return glyph;
  }
  function isEchBinding(binding) {
    var shape = num(binding && binding.shape);
    return !!str(binding && binding.ech_origin) || shape === 6 || shape === 10 || shape === 13;
  }
  function experienceTable(doc, className, columns, headers) {
    var wrap = el(doc, "div", "recipe-table-wrap");
    var table = el(doc, "table", "recipe-table experience-table " + className);
    table.setAttribute("role", "table");
    var cg = el(doc, "colgroup");
    columns.forEach(function (column) { cg.appendChild(el(doc, "col", column)); });
    table.appendChild(cg);
    var thead = el(doc, "thead"), row = el(doc, "tr");
    thead.setAttribute("role", "rowgroup");
    row.setAttribute("role", "row");
    headers.forEach(function (header) {
      var cell = el(doc, "th", "", header);
      cell.scope = "col";
      row.appendChild(cell);
    });
    thead.appendChild(row);
    var body = el(doc, "tbody");
    body.setAttribute("role", "rowgroup");
    add(table, thead, body);
    wrap.appendChild(table);
    return {
      wrap: wrap,
      append: function (entry) {
        entry.setAttribute("role", "row");
        Array.from(entry.cells).forEach(function (cell, index) {
          cell.setAttribute("role", "cell");
          if (index) {
            var label = el(doc, "span", "experience-field-label", headers[index]);
            label.setAttribute("aria-hidden", "true");
            cell.prepend(label);
          }
        });
        body.appendChild(entry);
      }
    };
  }
  function experiencePlanButton(doc, planId, box, app) {
    var button = el(doc, "button", "experience-plan-link", planId || "План");
    button.type = "button";
    button.title = "Показать коробку с этим планом";
    button.addEventListener("click", function () { app.showBox(box.id,planId); });
    return button;
  }
  function experienceReasonNode(doc, text) {
    return el(doc, "p", "experience-reason", text);
  }
  function experiencePlansNode(doc, summary, app) {
    var table = experienceTable(doc, "experience-plans",
      ["c-plan", "c-model", "c-bindings", "c-history", "c-state"],
      ["План", "Совместимость", "Привязки", "Опыт", "Статус"]);
    summary.plans.forEach(function (entry) {
      var plan = entry.plan || {};
      var planId = str(plan.id);
      var row = el(doc, "tr");
      var cell = el(doc, "td", "c-plan");
      if (entry.box && entry.box.id) {
        cell.appendChild(experiencePlanButton(doc, planId, entry.box, app));
      } else {
        cell.appendChild(el(doc, "code", "experience-id", planId || "План"));
      }
      cell.appendChild(el(doc, "small", "", entry.family));
      row.appendChild(cell);

      var model = el(doc, "td", "c-model");
      if (str(plan.proto)) model.appendChild(tag(doc, str(plan.proto).toUpperCase(), "mute"));
      if (entry.compatibility.length) {
        model.appendChild(el(doc, "small", "", entry.compatibility[0]));
      } else {
        model.appendChild(el(doc, "small", "", "Нет активных привязок"));
      }
      var contexts = entry.compatibility.slice(1);
      var modelDetails = plan.text;
      if (modelDetails) contexts.push(modelDetails);
      if (contexts.length) {
        var details = el(doc, "details", "plan-diagnostic panel-disclosure");
        details.dataset.key = "plan-diagnostic:" + entry.box.id + ":" + planId;
        var body = el(doc, "div", "plan-diagnostic-body");
        contexts.forEach(function (context) { body.appendChild(el(doc, "small", "", context)); });
        model.appendChild(add(details, el(doc, "summary", "", "Диагностика плана"), body));
      }
      row.appendChild(model);

      var bindings = el(doc, "td", "c-bindings");
      bindings.appendChild(el(doc, "b", "", String(entry.bindings)));
      if (entry.echBindings) bindings.appendChild(el(doc, "small", "", "ECH: " + entry.echBindings));
      if (!entry.bindings) bindings.appendChild(el(doc, "small", "", "точная привязка не подтверждена"));
      row.appendChild(bindings);

      var history = el(doc, "td", "c-history");
      if (entry.bindings) {
        history.appendChild(el(doc, "b", "", count(entry.bindings, "цель", "цели", "целей")));
      }
      if (entry.origins.length) history.appendChild(el(doc, "small", "", entry.origins.join(" · ")));
      row.appendChild(history);

      var state = el(doc, "td", "c-state");
      state.appendChild(tag(doc, entry.here ? "В этой сети" : "Другая сеть", entry.here ? "ok" : "mute"));
      row.appendChild(state);
      table.append(row);
    });
    return table.wrap;
  }
  function experienceBindingsNode(doc, summary, app, withoutPlan = 0) {
    var plans = summary.plans.filter(function (entry) { return entry.bindings > 0; });
    if (!plans.length) {
      return experienceReasonNode(doc, withoutPlan
        ? count(withoutPlan, "активная привязка", "активные привязки", "активных привязок") + " не связаны с текущим планом каталога."
        : "Сохранённые планы не имеют активных привязок.");
    }
    plans.sort(function (a, b) { return (b.lastConfirmedAt || 0) - (a.lastConfirmedAt || 0); });
    var table = experienceTable(doc, "experience-bindings",
      ["c-plan", "c-bindings", "c-ech", "c-confirmed"],
      ["План", "Привязки", "ECH", "Последнее подтверждение"]);
    plans.forEach(function (entry) {
      var tr = el(doc, "tr");
      var plan = el(doc, "td", "c-plan");
      var planId = str(entry.plan && entry.plan.id);
      if (entry.box && entry.box.id) plan.appendChild(experiencePlanButton(doc, planId, entry.box, app));
      else plan.appendChild(el(doc, "code", "experience-id", planId || "План"));
      plan.appendChild(el(doc, "small", "", entry.family));
      tr.appendChild(plan);

      var bindings = el(doc, "td", "c-bindings");
      bindings.appendChild(el(doc, "b", "", String(entry.bindings)));
      tr.appendChild(bindings);

      var ech = el(doc, "td", "c-ech", entry.echBindings ? String(entry.echBindings) : "—");
      tr.appendChild(ech);

      var at = num(entry.lastConfirmedAt);
      var when = el(doc, "td", "c-confirmed", at ? ago(app.serverNow() - at) : "время не передано");
      if (at) when.title = localTime(at);
      tr.appendChild(when);
      table.append(tr);
    });
    var wrap = el(doc, "div");
    wrap.appendChild(table.wrap);
    wrap.appendChild(el(doc, "p", "experience-reason",
      "Точный адрес, порт, протокол и профиль можно посмотреть в карточке коробки."));
    if (withoutPlan) {
      wrap.appendChild(el(doc, "p", "experience-reason",
        count(withoutPlan, "активная привязка", "активные привязки", "активных привязок") +
        " не связаны с текущим планом каталога."));
    }
    return wrap;
  }
  function boxNode(b,bi,opened) {
    var doc = this.doc, self = this;
    var card = el(doc, "details", "box-card");
    card.setAttribute("data-key", "box:" + str(b.id));
    card.setAttribute("data-flip-id", "box:" + str(b.id));
    var total=b.bindings.length;
    var sigs = list(b.signals);
    var first = sigs.length ? (str(sigs[0].human) || str(sigs[0].kind)) : "приметы не записаны";
    var facts = boxFacts(list(b.bindings));
    var nPlans = list(b.plans).length;

    var summary = el(doc, "summary", "box-summary");
    var glyph = catalogGlyph(doc, "box-number", "i-boxes");
    var main = el(doc, "div", "box-main");
    var name = el(doc, "div", "box-name", "Коробка " + (bi + 1));
    name.appendChild(el(doc, "code", "", str(b.id)));
    add(main, name, el(doc, "p", "box-signal", first + (sigs.length > 1 ? " · ещё " + (sigs.length - 1) : "")));

    var meta = el(doc, "div", "box-meta");
    facts.protos.forEach(function (p) { meta.appendChild(tag(doc, p)); });
    if (facts.v6) meta.appendChild(tag(doc, "IPv6"));
    if (facts.recheck) meta.appendChild(tag(doc, "перепроверяется: " + facts.recheck, "live"));
    if (facts.off) meta.appendChild(tag(doc, "выключено: " + facts.off, "mute"));
    var updated = parseTime(b.updated);
    if (updated) meta.appendChild(el(doc, "span", "box-when", "обновлена " + ago(this.serverNow() - updated)));

    var countBox = el(doc, "div", "box-count");
    add(countBox, el(doc, "strong", "", String(total)), el(doc, "span", "", plural(total, "цель", "цели", "целей") + " · " + count(nPlans, "план", "плана", "планов")));
    var chevron = svgEl(doc, "svg", { viewBox: "0 0 24 24", "aria-hidden": "true" }, "box-chevron");
    chevron.appendChild(svgEl(doc, "path", { d: "m7 10 5 5 5-5" }));
    add(summary, glyph, main, meta, countBox, chevron);

    card.appendChild(summary);
    const fill = () => {
    if (card.children.length>1) return;
    var visible=b.bindings.map(bd=>({bd}));
    var wrap = el(doc, "div", "box-body");
    var inner = el(doc, "div", "box-body-inner");
    var columns = el(doc, "div", "box-columns");
    var aside = el(doc, "div", "box-aside");
    var mainCol = el(doc, "div", "box-main-col");

    var dates = [];
    var created = parseTime(b.created);
    if (created) dates.push("найдена " + localTime(created));
    if (updated && updated !== created) dates.push("обновлена " + localTime(updated));
    if (dates.length) aside.appendChild(el(doc, "p", "box-dates", dates.join(" · ")));

    var sigWrap = el(doc, "div");
    sigWrap.appendChild(el(doc, "h4", "", "Поведение"));
    if (sigs.length) {
      var sl = el(doc, "ul", "signal-list");
      sigs.forEach(function (s) {
        var li = el(doc, "li", "", str(s.human) || str(s.kind));
        if (num(s.seen)) li.appendChild(el(doc, "small", "", "×" + s.seen));
        sl.appendChild(li);
      });
      sigWrap.appendChild(sl);
    } else {
      sigWrap.appendChild(el(doc, "p", "box-dates", "Приметы не записаны"));
    }
    aside.appendChild(sigWrap);

    var plansWrap = el(doc, "div");
    plansWrap.appendChild(el(doc, "h4", "", "Планы"));
    var plans = el(doc, "div", "plans");
    list(b.plans).forEach(function (p, pi) {
      var d = el(doc, "details", "plan panel-disclosure");
      d.setAttribute("data-key", "plan:" + str(b.id) + ":" + (p.id || pi));
      d.setAttribute("data-enabled", String(p.enabled !== false));
      var sum = el(doc, "summary");
      var short = planShort(p.text);
      var gist = short.length
        ? short.slice(0, 3).join(" · ") + (short.length > 3 ? " · ещё " + count(short.length - 3, "шаг", "шага", "шагов") : "")
        : str(p.human) || planGist(p.text) || str(p.id);
      add(sum,
        tag(doc, str(p.proto).toUpperCase() || "—"),
        el(doc, "span", "plan-gist", gist),
        el(doc, "span", "plan-wins", count(p.targets, "цель", "цели", "целей")));
      var planText = str(p.text);
      var pre = el(doc, "pre", "", (p.id ? "# " + p.id + (p.enabled === false ? " (выключен)" : "") + "\n" : "") + planText);
      pre.tabIndex = 0;
      pre.setAttribute("aria-label", "Текст плана " + (str(p.id) || String(pi + 1)));
      var explanation = planExplanation(doc, p.text);
      var confirmed = list(b.bindings).filter(function (bd) { return p.id && bd.plan_id === p.id && parseTime(bd.confirmed); });
      if (explanation && confirmed.length) {
        explanation.appendChild(el(doc, "p", "plan-proof", "Цели с подтверждением: " + confirmed.length));
      }
      add(d, sum, explanation, pre);
      d.open = opened.has(d.dataset.key);
      plans.appendChild(d);
    });
    if (!list(b.plans).length) plans.appendChild(el(doc, "p", "box-dates", "Планов нет"));
    plansWrap.appendChild(plans);
    aside.appendChild(plansWrap);

    var shown = visible.length;
    mainCol.appendChild(el(doc, "h4", "", shown === total
      ? count(total, "цель", "цели", "целей") : "Найдено " + shown + " из " + total));
    if (visible.length) {
      var tableWrap = el(doc, "div", "table-scroll");
      var table = el(doc, "table", "bindings");
      table.setAttribute("role", "table");
      var cg = el(doc, "colgroup");
      ["c-target", "c-proto", "c-level", "c-wins", "c-when"].forEach(function (c) { cg.appendChild(el(doc, "col", c)); });
      table.appendChild(cg);
      var thead = el(doc, "thead"), hr = el(doc, "tr");
      thead.setAttribute("role", "rowgroup");
      hr.setAttribute("role", "row");
      ["Цель", "Протокол", "Подтверждение", "Отклик", "Когда"].forEach(function (h) { hr.appendChild(el(doc, "th", "", h)); });
      thead.appendChild(hr);
      var tb = el(doc, "tbody");
      tb.setAttribute("role", "rowgroup");
      var now = self.serverNow();
      visible.sort(function (a, c) { return (parseTime(c.bd.confirmed) || 0) - (parseTime(a.bd.confirmed) || 0); });
      visible.forEach(function (v) {
        var bd = v.bd;
        var tr = el(doc, "tr");
        tr.setAttribute("role", "row");
        tr.setAttribute("data-enabled", String(bd.enabled !== false));
        var t = el(doc, "td", "t", targetLabel(bd.target));
        t.appendChild(el(doc, "small", "", bd.endpoint));
        t.appendChild(el(doc, "small", "target-plan", bd.plan_id));
        var proto = el(doc, "td", "n c-proto", shapeLabel(bd.shape, bd.transport) + " · " + familyLabel(bd.family));
        var lv = el(doc, "td", "c-level");
        add(lv, tag(doc, str(bd.level_name) || "не измерено", (bd.level || 0) >= 3 ? "ok" : (bd.level || 0) > 0 ? "warn" : "mute"));
        if (bd.recheck) add(lv, " ", tag(doc, "перепроверяется", "live"));
        if (bd.enabled === false) add(lv, " ", tag(doc, "выключено", "mute"));
        var nw = bd.ms + " мс";
        var wins = el(doc, "td", "n c-wins", String(nw));
        var c = parseTime(bd.confirmed);
        var when = el(doc, "td", "n c-when", c ? ago(now - c) : "—");
        if (c) when.title = localTime(c);
        proto.setAttribute("data-tail", nw + " · " + (c ? ago(now - c) : "время неизвестно"));
        [t, proto, lv, wins, when].forEach(function (cell) { cell.setAttribute("role", "cell"); });
        add(tr, t, proto, lv, wins, when);
        tb.appendChild(tr);
      });
      add(table, thead, tb);
      tableWrap.appendChild(table);
      mainCol.appendChild(tableWrap);
    }
    add(columns, aside, mainCol);
    inner.appendChild(columns);
    wrap.appendChild(inner);
    card.appendChild(wrap);

    };
    card.addEventListener("toggle", () => {if (card.open) fill()});
    card.expand = () => {fill();card.open=true};
    if (opened.has(card.dataset.key)) card.expand();
    return card;
  }

  window.R2WCatalog = function(groups, specs, descriptions, network, opened) {
    const cards = new Map(), summary={plans:[]};
    const app = {
      doc: document,
      serverNow: Date.now,
      showBox(id,planId) {
        const card=cards.get(id);
        card.expand();
        const plan=Array.from(card.querySelectorAll(".plan")).find(n=>n.dataset.key==="plan:"+id+":"+planId);
        if (!plan) return;
        plan.open=true;
        plan.firstElementChild.focus({preventScroll:true});
        plan.scrollIntoView({block:"center",behavior:document.documentElement.classList.contains("still") || matchMedia("(prefers-reduced-motion: reduce)").matches ? "instant":"smooth"});
      }
    };
    const iso=r=>new Date(r.at*1000).toISOString();
    for (const [id,items] of groups) {
      const t=items[0].target, here=t.network===network;
      const shape=shapeLabel(t.shape,t.transport);
      const verified=t.shape===5?"Двусторонний RTP":"Полный HTTP";
      const proto=t.transport===17?"UDP":"TCP";
      const family=t.endpoint.startsWith("[")?6:4;
      const context=[shape,familyLabel(family),"профиль "+t.profile,t.prefix?"префикс":"полный запрос"].join(" · ");
      const bindings=items.map(r=>({
        target:r.target.host,endpoint:r.target.endpoint,family,transport:t.transport,shape:t.shape,
        level:r.evidence==="Application"?4:3,level_name:r.evidence==="Application"?verified:"Ответ протокола",
        confirmed:iso(r),plan_id:r.recipe,ms:r.ms
      }));
      const byRecipe=new Map();
      for(const row of items) {
        if(!byRecipe.has(row.recipe))byRecipe.set(row.recipe,[]);
        byRecipe.get(row.recipe).push(row);
      }
      const signals=[];
      for (const [proof,level] of [[verified,4],["Ответ протокола",3]]) {
        const seen=bindings.filter(b=>b.level===level).length;
        if(seen)signals.push({human:proof+" · "+shape,seen});
      }
      signals.push({human:context},{human:(here?"Текущая сеть":"Другая сеть")+" · "+t.network.slice(0,12)+" · интерфейс "+t.interface+" · WinDivert "+t.backend});
      const box={id,updated:iso(items[0]),signals,bindings,plans:[]};
      for(const [recipe,rows] of byRecipe) {
        const body=specs.find(p=>p.name===recipe)?.body || recipe;
        const plan={id:recipe,text:body==="Direct"?body:"proto "+body,human:descriptions[recipe],proto,targets:rows.length};
        box.plans.push(plan);
        const http=rows.filter(r=>r.evidence==="Application").length;
        summary.plans.push({plan,box,here,family:plan.human,compatibility:[context,id,signals.at(-1).human],
          bindings:rows.length,echBindings:isEchBinding(t)?rows.length:0,
          origins:[http?verified+" · "+http:"",rows.length>http?"Ответ протокола · "+(rows.length-http):"",rows[0].ms+" мс"].filter(Boolean),lastConfirmedAt:rows[0].at*1000});
      }
      cards.set(id,boxNode.call(app,box,cards.size,opened));
    }
    return {
      boxes:[...cards.values()],
      plans:()=>experiencePlansNode(document,summary,app),
      bindings:()=>experienceBindingsNode(document,summary,app)
    };
  };
})();

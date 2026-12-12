// AGPL-3.0-only. Метод App.prototype.renderCpuHistory перенесён без изменений
// из crates/r2o-panel/assets/panel.js в t0fox/r2o на ревизии 15bcf86e7e0cf4c0e1f62b9238f22c3bc28e01e1.
// Адаптер передаёт измеренную нагрузку дерева процессов R2W.
(() => {
  'use strict';
  const IDLE_POLL_MS = 5000, POLL_MS = 2500;
  const discoveryMotion = svg => motion() && svg.getClientRects().length > 0;
  function App() {}
  App.prototype.renderCpuHistory = function (used) {
    var plot = this.$("cpu-plot");
    if (!plot) return;
    var now = this.received;
    if (!this.cpuHistory) this.cpuHistory = [];
    var samples = this.cpuHistory;
    if (used === null || (samples.length && samples[samples.length - 1].at > now)) samples.length = 0;
    while (samples.length && samples[0].at < now - 300000) samples.shift();
    if (used !== null) {
      if (samples.length && samples[samples.length - 1].at === now) samples.pop();
      samples.push({ at: now, value: used });
      if (samples.length > 300) samples.shift();
    }
    if (!plot.refresh) {
      var ranges = this.$("cpu-ranges"), svg = this.$("cpu-chart");
      var line = svg.querySelector(".cpu-path"), area = svg.querySelector(".cpu-area");
      var axis = plot.nextElementSibling, last = plot.querySelector(".cpu-last");
      var cursor = plot.querySelector(".cpu-cursor"), span = 60000, points = [];
      function changeRange(event) {
        var button = event.target.closest("button[data-seconds]");
        if (!button || button.getAttribute("aria-pressed") === "true") return;
        for (var option of ranges.children) option.setAttribute("aria-pressed", String(option === button));
        span = Number(button.dataset.seconds) * 1000;
        axis.firstElementChild.textContent = span === 60000 ? "−60 с" : "−5 мин";
        axis.children[1].textContent = span === 60000 ? "−30 с" : "−2,5 мин";
        plot.refresh();
        if (discoveryMotion(svg)) svg.animate([{ opacity: .35 }, { opacity: 1 }], { duration: 180 });
      }
      ranges.addEventListener("click", changeRange);
      var pointerX = null, keyboardAt = null;
      function updateCursor() {
        var index = points.length - 1;
        plot.tabIndex = points.length ? 0 : -1;
        plot.setAttribute("aria-valuemax", String(Math.max(0, index)));
        if (!points.length) {
          keyboardAt = pointerX = null;
          cursor.hidden = true;
          plot.setAttribute("aria-valuenow", "0");
          plot.setAttribute("aria-valuetext", "Нет замеров CPU");
          return;
        }
        if (keyboardAt !== null) {
          index = Math.max(0, points.findIndex(function (p) { return p.at >= keyboardAt; }));
          keyboardAt = points[index].at;
        } else if (pointerX !== null) {
          while (index > 0 && Math.abs(points[index - 1].x - pointerX) < Math.abs(points[index].x - pointerX)) index--;
        }
        var nearest = points[index];
        var label = new Date(nearest.at).toLocaleTimeString("ru-RU") + " · " + nearest.value + "%";
        plot.setAttribute("aria-valuenow", String(index));
        plot.setAttribute("aria-valuetext", label);
        cursor.hidden = keyboardAt === null && pointerX === null;
        if (cursor.hidden) return;
        cursor.style.left = nearest.x / 5 + "%";
        cursor.toggleAttribute("data-right", nearest.x > 250);
        cursor.firstElementChild.textContent = label;
      }
      plot.addEventListener("focus", function () {
        if (points.length && pointerX === null) keyboardAt = points[points.length - 1].at;
        updateCursor();
      });
      plot.addEventListener("blur", function () { keyboardAt = null; updateCursor(); });
      plot.addEventListener("keydown", function (event) {
        if (!points.length) return;
        var index = Number(plot.getAttribute("aria-valuenow"));
        switch (event.key) {
          case "Home": index = 0; break;
          case "End": index = points.length - 1; break;
          case "ArrowLeft": case "ArrowDown": index--; break;
          case "ArrowRight": case "ArrowUp": index++; break;
          case "Escape": keyboardAt = pointerX = null; updateCursor(); return;
          default: return;
        }
        event.preventDefault();
        pointerX = null;
        keyboardAt = points[Math.min(points.length - 1, Math.max(0, index))].at;
        updateCursor();
      });
      function pointAt(event) {
        keyboardAt = null;
        var rect = plot.getBoundingClientRect();
        pointerX = (event.clientX - rect.left) * 500 / rect.width;
        updateCursor();
      }
      plot.addEventListener("pointerdown", pointAt);
      plot.addEventListener("pointermove", pointAt);
      plot.addEventListener("pointerup", function (event) {
        if (event.pointerType === "touch" && points.length) keyboardAt = points[Number(plot.getAttribute("aria-valuenow"))].at;
      });
      ["pointerleave", "pointercancel"].forEach(function (name) {
        plot.addEventListener(name, function () { pointerX = null; updateCursor(); });
      });
      var previousTime = 0, previousSpan, slide, dot;
      plot.refresh = function () {
        cursor.hidden = true;
        last.hidden = !samples.length;
        var end = samples.length ? samples[samples.length - 1].at : 0;
        points = samples.filter(function (p) { return end - p.at <= span; }).map(function (p) {
          return { at: p.at, value: p.value, x: Math.round(5000 * (1 - (end - p.at) / span)) / 10 };
        });
        var path = "", fill = "", start, prev;
        var peak = points.reduce(function (max, p) { return Math.max(max, p.value); }, 0);
        var max = Math.max(25, Math.ceil(peak / 25) * 25);
        function closeArea() { if (prev) fill += "V100H" + start + "Z"; }
        points.forEach(function (p) {
          var y = 100 - p.value * 100 / max, part;
          if (!prev || p.at - prev.at > IDLE_POLL_MS + POLL_MS) {
            closeArea();
            start = p.x;
            part = "M" + p.x + " " + y + "h0";
          } else {
            var half = (prev.x + p.x) / 2;
            part = "C" + half + " " + prev.y + " " + half + " " + y + " " + p.x + " " + y;
          }
          path += part;
          fill += part;
          p.y = y;
          prev = p;
        });
        closeArea();
        area.setAttribute("d", fill);
        line.setAttribute("d", path);
        if (prev) last.style.top = prev.y + "%";
        var elapsed = end - previousTime;
        if (slide) slide.cancel();
        if (dot) dot.cancel();
        updateCursor();
        if (prev && pointerX === null && keyboardAt === null && previousSpan === span && elapsed > 0 && elapsed <= IDLE_POLL_MS + POLL_MS && discoveryMotion(svg)) {
          slide = svg.querySelector(".cpu-series").animate([
            { transform: "translateX(" + (100 * elapsed / span) + "%)" }, { transform: "translateX(0)" }
          ], { duration: 360, easing: "ease-out" });
          dot = last.animate([{ opacity: 0 }, { opacity: 0, offset: .8 }, { opacity: 1 }], { duration: 420 });
        }
        previousTime = end;
        previousSpan = span;
        plot.dataset.ceiling = prev ? max + "%" : "";
        svg.setAttribute("aria-label", prev ? "Нагрузка CPU за последние " + span / 1000 +
          " с. Замеров " + points.length + ", максимум " + peak + "%, последнее значение " + prev.value + "%" : "Нет замеров CPU");
      };
    }
    plot.refresh();
  };

  const chart = new App();
  chart.$ = id => document.getElementById(id);
  window.sampleR2wCpu = (percent, at = Date.now()) => {
    if (chart.received && at >= chart.received && at - chart.received < 500) return;
    chart.received = at;
    chart.renderCpuHistory(percent == null ? null : Number(percent.toFixed(1)));
  };
})();

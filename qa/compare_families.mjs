// Сравнение роли имени в раскрытой коробке. Вызываем coveredBy напрямую
// из проверенного checkout R2O. Все файлы приложения находятся во временной папке.
import assert from "node:assert/strict";
import { createRequire } from "node:module";
import { spawnSync } from "node:child_process";
import { copyFileSync, mkdirSync, mkdtempSync, readFileSync, writeFileSync } from "node:fs";
import { isIP } from "node:net";
import { join, resolve } from "node:path";

const [upstream, executable, fixture] = process.argv.slice(2);
const require = createRequire(import.meta.url);
const { coveredBy } = require(resolve(upstream, "crates/r2o-panel/assets/panel.js"));
const base = JSON.parse(readFileSync(fixture, "utf8"));
const dir = mkdtempSync(resolve("build", "family-comparison-"));
const exe = join(dir, "R2W.exe");
copyFileSync(executable, exe);
mkdirSync(join(dir, "R2W.data"));

const group = { suffix: "example1.org", family: 4, transport: 6, shape: 1,
    probe_path: "/", exceptions: [{ name: "chat.example1.org" }, "cdn.example1.org"] };
const total = 1024;
const names = ["host.example1.org", "node1.example1.org", "example1.org", "other.example1.org",
    "chat.example1.org", "cdn.example1.org", "notexample1.org", "test.example1.org.invalid",
    "deep.host.example1.org", "192.0.2.9", "UPPER.EXAMPLE1.ORG.", "example1.org.invalid"];
const counts = [];
for (const [seq, active] of [true, false, true, true].entries()) {
    const source = join(dir, seq + ".json");
    const shots = join(dir, String(seq));
    const catalog = [];
    const reference = [];
    const plain = [];
    for (let i = 0; i < total; i++) {
        const n = i + seq * total;
        const row = structuredClone(base.catalog[0]);
        const target = row.target;
        const name = names[n % names.length];
        target.host = isIP(name) || name.includes("cdn.") || name.includes("chat.") || name === group.suffix
            ? name : "x" + i + "." + name;
        const family = n % 7 === 0 ? 6 : 4;
        target.endpoint = family === 6 ? "[2001:db8::" + (i + 1).toString(16) + "]:443"
            : "192.0." + (i >> 8) + "." + (i & 255) + ":443";
        target.shape = n % 5 === 0 ? 2 : n % 11 === 0 ? 6 : 1;
        row.at -= (i * 13 + seq) % 31;
        catalog.push(row);
        const binding = { target: target.host, kind: isIP(target.host) ? "addr" : "name",
            shape: target.shape, family, transport: target.transport, probe_path: "/" };
        const hit = coveredBy(binding, [{ ...group, active }]);
        if (hit) reference.push([i, hit.suffix]);
        else plain.push(i);
    }
    writeFileSync(source, JSON.stringify({ ...base, enabled: active, catalog }));
    const result = spawnSync(exe, ["--ui-test", shots, source, "coverage"],
        { cwd: dir, timeout: 60000, windowsHide: true });
    assert.equal(result.status, 0, "Ошибка проверки " + shots);
    const view = JSON.parse(readFileSync(join(shots, "coverage.json"), "utf8"));
    assert.equal(view.total, total);
    assert.deepEqual(view.plain.sort((a, b) => a - b), plain);
    assert.deepEqual(view.covered.sort((a, b) => a[0] - b[0]), reference);
    counts.push({ active, total, plain: plain.length, covered: reference.length });
}
console.log(JSON.stringify(counts));

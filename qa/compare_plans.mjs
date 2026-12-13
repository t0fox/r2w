// Берём закрытую функцию панели R2O из того же файла, что и coveredBy.
// Добавляем экспорт только в памяти, не меняя исходники эталона.
import assert from "node:assert/strict";
import { readFileSync } from "node:fs";
import { join } from "node:path";
import { runInNewContext } from "node:vm";

const [upstream, base, snapshot, render] = process.argv.slice(2);
const source = readFileSync(join(upstream, "crates/r2o-panel/assets/panel.js"), "utf8");
const sandbox = { module: { exports: {} } };
runInNewContext(source.replace("module.exports = api;", "module.exports = { discoveryPlanSummary, recipeFamilyLabel, modelSummaryText };"),
    sandbox, { timeout: 5000 });
const fixture = JSON.parse(readFileSync(snapshot || join(base, "layout-14.json")));
const actual = JSON.parse(readFileSync(join(render || join(base, "layout-14"), "plans.json")));
const box = fixture.boxes[0];
box.bindings = fixture.catalog.map(b => ({
    target: b.target.host, shape: b.target.shape, transport: b.target.transport,
    family: b.target.endpoint.startsWith("[") ? 6 : 4, port: Number(b.target.endpoint.split(":").at(-1)),
    tcp_profile: b.target.profile, plan_id: b.report.plan_id, verified_by: 2,
    confirmed: new Date(b.at * 1000).toISOString()
}));
const history = fixture.experience.map(e => ({
    plan_id: e.owner?.plan_id, successes: e.plan_successes,
    confirmed_at: e.success_at, state: e.rejected_at > e.success_at ? "rejected" : "confirmed",
    program_match: box.plans.some(p => p.id === e.owner?.plan_id && p.recipe === e.recipe)
}));
const { discoveryPlanSummary, recipeFamilyLabel, modelSummaryText } = sandbox.module.exports;
const reference = discoveryPlanSummary({ boxes: [box] }, history);
assert.equal(reference.plans.length, actual.length);
assert.equal(reference.bindings, 683);
for (const item of reference.plans) {
    const row = actual.find(r => r.id === item.plan.id);
    const lines = row.facts.split("\n");
    if (["Header", "Reverse", "Middle"].includes(item.plan.recipe)) {
        const flags = 1 | 16;
        assert(lines.includes("Семейство · " + recipeFamilyLabel("measured_split")));
        assert(lines.includes("Параметры · " + modelSummaryText({ flags, split_count: 1 })));
    }
    assert.equal(row.proof, "Цели с подтверждением · " + item.bindings);
    assert(lines.includes("Привязки ECH · " + item.echBindings));
    assert(lines.includes("Повторные успехи · " + item.repeatedChecks));
    assert(lines.includes("Записей в истории · " + item.history));
    assert(lines.includes("Последний исход · " + (item.lastState === "rejected" ? "Есть отказ" : "Подтверждён")));
    assert(lines.includes(item.origins.join(" · ")));
    assert.equal(lines.filter(l => l.includes(" · порт ")).length, item.compatibility.length);
}
console.log("Сводки R2O и Slint, планов", actual.length, "привязок", reference.bindings, "записей истории", history.length);
